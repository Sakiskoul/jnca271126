package main

import (
	"bufio"
	"crypto/ecdsa"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params"
)

type mainnetOpts struct {
	role       string
	ip         string
	port       int
	bootnodes  []string
	victimENR  string
	keys       string
	count      int
	observe    time.Duration
	sample     time.Duration
	reconEvery time.Duration
	pingEvery  time.Duration
	pingWindow time.Duration
	replace    bool
	replaceAt  time.Duration
	out        string
	enrOut     string
	label      string
}

func parseBootnodes(urls []string) ([]*enode.Node, error) {
	if len(urls) == 0 {
		urls = params.V5Bootnodes
	}
	var out []*enode.Node
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		n, err := enode.Parse(enode.ValidSchemes, u)
		if err != nil {
			return nil, fmt.Errorf("bootnode %q: %w", u, err)
		}
		out = append(out, n)
	}
	return out, nil
}

func loadKeys(path string) ([]*ecdsa.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var keys []*ecdsa.PrivateKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := crypto.HexToECDSA(line)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", line, err)
		}
		keys = append(keys, k)
	}
	return keys, sc.Err()
}

func mintKeysFile(victimENR, dists string, per int, out string) error {
	if victimENR == "" || dists == "" {
		return fmt.Errorf("mintkeys needs -victim-enr and -dists")
	}
	v, err := enode.Parse(enode.ValidSchemes, victimENR)
	if err != nil {
		return fmt.Errorf("victim ENR: %w", err)
	}
	ref := v.ID()
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	n := 0
	for _, d := range parseSeeds(dists) {
		for i := 0; i < per; i++ {
			k := mintAt(rng, ref, int(d))
			if _, err := fmt.Fprintf(f, "%x\n", crypto.FromECDSA(k)); err != nil {
				return err
			}
			n++
		}
	}
	fmt.Printf("minted %d keys at distances %s\n", n, dists)
	return nil
}

func runMainnet(o mainnetOpts) error {
	ip := net.ParseIP(o.ip)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("need an IPv4 -ip, got %q", o.ip)
	}
	switch o.role {
	case "victim":
		return mainnetVictim(o, ip)
	case "honest":
		return mainnetHonest(o, ip)
	case "adversary":
		return mainnetAdversary(o, ip)
	default:
		return fmt.Errorf("unknown -role %q (victim, honest or adversary)", o.role)
	}
}

func procResources() (cpuSeconds float64, rssBytes int64) {
	const clkTck = 100.0
	if b, err := os.ReadFile("/proc/self/stat"); err == nil {
		s := string(b)
		if i := strings.LastIndexByte(s, ')'); i >= 0 {
			f := strings.Fields(s[i+1:])
			if len(f) > 12 {
				ut, _ := strconv.ParseFloat(f[11], 64)
				st, _ := strconv.ParseFloat(f[12], 64)
				cpuSeconds = (ut + st) / clkTck
			}
		}
	}
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 1 {
			pages, _ := strconv.ParseInt(f[1], 10, 64)
			rssBytes = pages * int64(os.Getpagesize())
		}
	}
	return cpuSeconds, rssBytes
}

func mainnetVictim(o mainnetOpts, ip net.IP) error {
	boot, err := parseBootnodes(o.bootnodes)
	if err != nil {
		return err
	}
	cfg := discover.Config{}
	v, err := startNodeAt(keyFrom(rand.New(rand.NewSource(time.Now().UnixNano()))), nil, boot, "victim", cfg, ip, o.port)
	if err != nil {
		return err
	}
	defer v.close()
	if o.enrOut != "" {
		if err := os.WriteFile(o.enrOut, []byte(v.rec().String()+"\n"), 0o644); err != nil {
			return err
		}
	}
	fmt.Println("victim", v.rec().String())
	members, err := newCSV(o.out, []string{"t_s", "id", "ip", "port", "seq", "live"})
	if err != nil {
		return err
	}
	defer members.close()
	summary, err := newCSV(o.out+".summary.csv", []string{"t_s", "table_size", "live", "rx_bytes", "tx_bytes", "cpu_s", "rss_bytes"})
	if err != nil {
		return err
	}
	defer summary.close()
	start := time.Now()
	for time.Since(start) < o.observe {
		time.Sleep(o.sample)
		t := int(time.Since(start).Seconds())
		total, live := 0, 0
		for _, b := range v.udp.Nodes() {
			for _, e := range b {
				total++
				lv := 0
				if e.Live {
					live++
					lv = 1
				}
				ap := endpointOf(e.Node)
				members.row(t, e.Node.ID().TerminalString(), ap.Addr().String(), ap.Port(), e.Node.Seq(), lv)
			}
		}
		rxB, _, txB, _ := v.conn.traffic()
		cpu, rss := procResources()
		summary.row(t, total, live, rxB, txB, cpu, rss)
	}
	return nil
}

func mainnetHonest(o mainnetOpts, ip net.IP) error {
	keys, err := loadKeys(o.keys)
	if err != nil {
		return err
	}
	if o.count > 0 && o.count < len(keys) {
		keys = keys[:o.count]
	}
	victim, err := enode.Parse(enode.ValidSchemes, o.victimENR)
	if err != nil {
		return fmt.Errorf("victim ENR: %w", err)
	}
	boot, err := parseBootnodes(o.bootnodes)
	if err != nil {
		return err
	}
	boot = append([]*enode.Node{victim}, boot...)
	cfg := discover.Config{}
	var nodes []*node
	for i, k := range keys {
		n, err := startNodeAt(k, nil, boot, "honest", cfg, ip, o.port+i)
		if err != nil {
			return fmt.Errorf("honest %d: %w", i, err)
		}
		nodes = append(nodes, n)
		n.udp.Ping(victim)
	}
	defer func() {
		for _, n := range nodes {
			n.close()
		}
	}()
	fmt.Printf("honest %d identities on %s ports %d-%d\n", len(nodes), ip, o.port, o.port+len(nodes)-1)
	start := time.Now()
	for time.Since(start) < o.observe {
		time.Sleep(o.pingEvery)

		if o.pingWindow > 0 && time.Since(start) >= o.pingWindow {
			continue
		}
		for _, n := range nodes {
			go n.udp.Ping(victim)
		}
	}
	return nil
}

func mainnetAdversary(o mainnetOpts, ip net.IP) error {
	victim, err := enode.Parse(enode.ValidSchemes, o.victimENR)
	if err != nil {
		return fmt.Errorf("victim ENR: %w", err)
	}
	controlled := map[enode.ID]*ecdsa.PrivateKey{}
	if o.keys != "" {
		keys, err := loadKeys(o.keys)
		if err != nil {
			return err
		}
		for _, k := range keys {
			controlled[idOf(k)] = k
		}
	}
	cfg := discover.Config{}
	probe, err := startNodeAt(keyFrom(rand.New(rand.NewSource(time.Now().UnixNano()))), nil, nil, "probe", cfg, ip, o.port)
	if err != nil {
		return err
	}
	defer probe.close()

	rounds, err := newCSV(o.out, []string{"t_s", "round", "requests", "rx_bytes", "tx_bytes",
		"disclosed_round", "disclosed_union", "controlled_seen", "controlled_at_adv", "controlled_at_honest"})
	if err != nil {
		return err
	}
	defer rounds.close()
	repl, err := newCSV(o.out+".replace.csv", []string{"id", "bucket_dist", "started_s", "flipped_s", "final_ip"})
	if err != nil {
		return err
	}
	defer repl.close()

	union := map[enode.ID]*enode.Node{}
	firstSeen := map[enode.ID]int{}
	adv := map[enode.ID]*node{}
	started := map[enode.ID]time.Time{}
	flipped := map[enode.ID]int{}
	defer func() {
		for _, a := range adv {
			a.close()
		}
	}()

	start := time.Now()
	round := 0
	totalReq := 0
	advIP, _ := netip.AddrFromSlice(ip.To4())
	for time.Since(start) < o.observe {
		round++
		rc := recon(probe, victim)
		totalReq += rc.requests
		t := int(time.Since(start).Seconds())
		for id, r := range rc.disclosed {
			if _, ok := union[id]; !ok {
				firstSeen[id] = t
			}
			union[id] = r
		}

		seen, atAdv, atHonest := 0, 0, 0
		for id := range controlled {
			r, ok := rc.disclosed[id]
			if !ok {
				continue
			}
			seen++
			if endpointOf(r).Addr() == advIP {
				atAdv++
				if _, done := flipped[id]; !done && !started[id].IsZero() {
					flipped[id] = t
					dist := enode.LogDist(victim.ID(), id)
					repl.row(id.TerminalString(), dist, int(started[id].Sub(start).Seconds()), t, advIP.String())
				}
			} else {
				atHonest++
			}
		}
		rxB, _, txB, _ := probe.conn.traffic()
		rounds.row(t, round, totalReq, rxB, txB, len(rc.disclosed), len(union), seen, atAdv, atHonest)

		if o.replace && time.Since(start) >= o.replaceAt {
			for id, r := range rc.disclosed {
				k, mine := controlled[id]
				if !mine {
					continue
				}
				if _, running := adv[id]; running {
					continue
				}
				if endpointOf(r).Addr() == advIP {
					continue
				}
				port := o.port + 1 + len(adv)
				db, err := maxSeqDB(fmt.Sprintf("%s-adv-%d", o.out, len(adv)), k)
				if err != nil {
					return err
				}
				a, err := startNodeAt(k, db, nil, "adv", cfg, ip, port)
				if err != nil {
					return fmt.Errorf("adversary identity: %w", err)
				}
				adv[id] = a
				started[id] = time.Now()
				go a.udp.Ping(victim)
			}

			for _, a := range adv {
				go a.udp.Ping(victim)
			}
		}
		time.Sleep(o.reconEvery)
	}

	dump, err := newCSV(o.out+".disclosed.csv", []string{"id", "ip", "port", "seq", "controlled", "first_seen_s"})
	if err != nil {
		return err
	}
	defer dump.close()
	ids := make([]enode.ID, 0, len(union))
	for id := range union {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	for _, id := range ids {
		r := union[id]
		ap := endpointOf(r)
		_, mine := controlled[id]
		dump.row(id.TerminalString(), ap.Addr().String(), ap.Port(), r.Seq(), mine, firstSeen[id])
	}
	return nil
}
