package main

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

type connOpts struct {
	honest, boot int
	seeds        []int64
	scenario     string
	observe      time.Duration
	out, events  string
	tmp          string
}

type recDialer struct {
	mu    sync.Mutex
	local map[string]bool
}

func (r *recDialer) Dial(ctx context.Context, n *enode.Node) (net.Conn, error) {
	ap, ok := n.TCPEndpoint()
	if !ok {
		return nil, fmt.Errorf("no tcp endpoint")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", ap.String())
	if err == nil {
		r.mu.Lock()
		r.local[c.LocalAddr().String()] = true
		r.mu.Unlock()
	}
	return c, err
}

func (r *recDialer) has(addr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.local[addr]
}

type rnode struct {
	srv  *p2p.Server
	key  *ecdsa.PrivateKey
	role string
}

func (r *rnode) tcp() netip.AddrPort {
	ap, _ := r.srv.Self().TCPEndpoint()
	return ap
}

func keepalive(cands enode.Iterator) p2p.Protocol {
	return p2p.Protocol{Name: "hrm", Version: 1, Length: 1, DialCandidates: cands,
		Run: func(p *p2p.Peer, rw p2p.MsgReadWriter) error {
			for {
				msg, err := rw.ReadMsg()
				if err != nil {
					return err
				}
				msg.Discard()
			}
		}}
}

type serverSpec struct {
	key       *ecdsa.PrivateKey
	boot      []*enode.Node
	static    []*enode.Node
	maxPeers  int
	noDial    bool
	db        string
	listen    string
	cands     enode.Iterator
	dialer    *recDialer
	role      string
}

func startServer(s serverSpec) (*rnode, error) {
	if s.listen == "" {
		s.listen = "127.0.0.1:0"
	}
	cfg := p2p.Config{
		PrivateKey: s.key, MaxPeers: s.maxPeers, NoDial: s.noDial,
		DiscoveryV5: true, BootstrapNodesV5: s.boot, StaticNodes: s.static,
		NodeDatabase: s.db, ListenAddr: s.listen, DiscAddr: "127.0.0.1:0",
		Protocols: []p2p.Protocol{keepalive(s.cands)}, Logger: discard,
	}
	if s.dialer != nil {
		cfg.Dialer = s.dialer
	}
	srv := &p2p.Server{Config: cfg}
	if err := srv.Start(); err != nil {
		return nil, err
	}
	return &rnode{srv: srv, key: s.key, role: s.role}, nil
}

type peerCounts struct{ outH, outA, inH, inA int }

func runConn(o connOpts) error {
	out, err := newCSV(o.out, []string{"seed", "scenario", "t_s", "out_honest", "out_adv",
		"in_honest", "in_adv", "peers", "table", "table_adv_frac", "recovered"})
	if err != nil {
		return err
	}
	defer out.close()
	ev, err := newCSV(o.events, []string{"seed", "scenario", "event", "value"})
	if err != nil {
		return err
	}
	defer ev.close()
	for _, seed := range o.seeds {
		if err := connSeed(o, seed, out, ev); err != nil {
			return err
		}
	}
	return nil
}

func connSeed(o connOpts, seed int64, out, ev *csvOut) error {
	rng := rand.New(rand.NewSource(seed))
	dir := filepath.Join(o.tmp, fmt.Sprintf("conn-%s-%d", o.scenario, seed))
	os.RemoveAll(dir)
	defer os.RemoveAll(dir)

	var all []*rnode
	defer func() {
		for _, n := range all {
			n.srv.Stop()
		}
	}()
	byID := map[enode.ID]*rnode{}
	var boots []*enode.Node
	for i := 0; i < o.boot; i++ {
		n, err := startServer(serverSpec{key: keyFrom(rng), boot: append([]*enode.Node(nil), boots...),
			maxPeers: 20, role: "boot"})
		if err != nil {
			return err
		}
		all = append(all, n)
		byID[n.srv.Self().ID()] = n
		boots = append(boots, n.srv.Self())
	}
	var honest []*rnode
	for i := o.boot; i < o.honest; i++ {
		n, err := startServer(serverSpec{key: keyFrom(rng), boot: boots, maxPeers: 50, role: "honest"})
		if err != nil {
			return err
		}
		all = append(all, n)
		honest = append(honest, n)
		byID[n.srv.Self().ID()] = n
	}
	time.Sleep(10 * time.Second)

	vkey := keyFrom(rng)
	mix := enode.NewFairMix(100 * time.Millisecond)
	var static []*enode.Node
	if o.scenario == "static-outage" {
		static = []*enode.Node{honest[0].srv.Self(), honest[1].srv.Self()}
	}
	vdb := filepath.Join(dir, "victim-db")
	victim, err := startServer(serverSpec{key: vkey, boot: boots, static: static, maxPeers: 50,
		db: vdb, cands: mix, role: "victim"})
	if err != nil {
		return err
	}
	mix.AddSource(enode.NewBufferIter(victim.srv.DiscoveryV5().RandomNodes(), 32))
	if o.scenario == "dns" {
		var list []*enode.Node
		for _, i := range rng.Perm(len(honest))[:32] {
			list = append(list, honest[i].srv.Self())
		}
		mix.AddSource(enode.CycleNodes(list))
	}
	victimRef := []*rnode{victim}
	defer func() { victimRef[0].srv.Stop() }()
	time.Sleep(40 * time.Second)

	advTCP := map[netip.AddrPort]bool{}
	advDial := &recDialer{local: map[string]bool{}}
	recovered := map[enode.ID]*rnode{}
	var advMu sync.Mutex

	spawnAdv := func(id enode.ID, key *ecdsa.PrivateKey, ping bool) *rnode {
		spec := serverSpec{key: key, maxPeers: 200, noDial: ping, dialer: advDial, role: "adv"}
		if !ping {
			spec.cands = enode.IterNodes(nil)
		}
		a, err := startServer(spec)
		if err != nil {
			return nil
		}
		advMu.Lock()
		all = append(all, a)
		advTCP[a.tcp()] = true
		recovered[id] = a
		advMu.Unlock()
		if ping {
			go a.srv.DiscoveryV5().Ping(victimRef[0].srv.Self())
		}
		return a
	}
	takeover := func() {
		for _, r := range victimRef[0].srv.DiscoveryV5().AllNodes() {
			id := r.ID()
			advMu.Lock()
			_, done := recovered[id]
			advMu.Unlock()
			h := byID[id]
			if done || h == nil || h.role == "adv" {
				continue
			}
			spawnAdv(id, h.key, true)
		}
	}
	count := func() (peerCounts, int, float64) {
		var pc peerCounts
		for _, p := range victimRef[0].srv.Peers() {
			ra := p.RemoteAddr().String()
			if p.Inbound() {
				if advDial.has(ra) {
					pc.inA++
				} else {
					pc.inH++
				}
				continue
			}
			ap := netip.MustParseAddrPort(ra)
			advMu.Lock()
			isAdv := advTCP[ap]
			advMu.Unlock()
			if isAdv {
				pc.outA++
			} else {
				pc.outH++
			}
		}
		tab := victimRef[0].srv.DiscoveryV5().AllNodes()
		adv := 0
		for _, r := range tab {
			ap, _ := r.TCPEndpoint()
			advMu.Lock()
			if advTCP[ap] {
				adv++
			}
			advMu.Unlock()
		}
		return pc, len(tab), frac(adv, len(tab))
	}
	record := func(t time.Duration) {
		pc, tab, af := count()
		advMu.Lock()
		nrec := len(recovered)
		advMu.Unlock()
		out.row(seed, o.scenario, int(t.Seconds()), pc.outH, pc.outA, pc.inH, pc.inA,
			pc.outH+pc.outA+pc.inH+pc.inA, tab, af, nrec)
	}
	record(0)

	churn := o.scenario != "baseline" && o.scenario != "static-outage"
	const meanLife = 60.0
	start := time.Now()
	takeover()
	nextTakeover := 5 * time.Second
	restarted := false
	outageDone := false
	for time.Since(start) < o.observe {
		time.Sleep(time.Second)
		el := time.Since(start)
		if el >= nextTakeover {
			takeover()
			nextTakeover += 5 * time.Second
		}
		if churn {
			for _, p := range victimRef[0].srv.Peers() {
				if rng.Float64() < 1.0/meanLife {
					p.Disconnect(p2p.DiscRequested)
				}
			}
		}
		if o.scenario == "inbound-fill" && el > 5*time.Second && el < 7*time.Second {
			for i := 0; i < 40; i++ {
				k := keyFrom(rng)
				a := spawnAdv(idOf(k), k, false)
				if a != nil {
					a.srv.AddPeer(victimRef[0].srv.Self())
				}
			}
		}
		if o.scenario == "restart" && !restarted && el > o.observe/2 {
			restarted = true
			victimRef[0].srv.Stop()
			db, err := enode.OpenDB(vdb)
			if err == nil {
				seeds := db.QuerySeeds(1000, 5*24*time.Hour)
				forged := 0
				for _, s := range seeds {
					ap, _ := s.TCPEndpoint()
					advMu.Lock()
					if advTCP[ap] {
						forged++
					}
					advMu.Unlock()
				}
				ev.row(seed, o.scenario, "db_seeds_at_restart", len(seeds))
				ev.row(seed, o.scenario, "db_seeds_forged", forged)
				db.Close()
			}
			mix2 := enode.NewFairMix(100 * time.Millisecond)
			nv, err := startServer(serverSpec{key: vkey, boot: boots, maxPeers: 50, db: vdb,
				cands: mix2, role: "victim"})
			if err != nil {
				return err
			}
			mix2.AddSource(enode.NewBufferIter(nv.srv.DiscoveryV5().RandomNodes(), 32))
			victimRef[0] = nv
			advMu.Lock()
			recovered = map[enode.ID]*rnode{}
			advMu.Unlock()
		}
		if o.scenario == "static-outage" && !outageDone && el > 10*time.Second {
			outageDone = true
			for _, s := range static {
				h := byID[s.ID()]
				listen := h.tcp().String()
				h.srv.Stop()
				a := spawnAdv(s.ID(), h.key, false)
				if a != nil {
					a.srv.AddPeer(victimRef[0].srv.Self())
				}
				go func(h *rnode, listen string) {
					time.Sleep(10 * time.Second)
					nh, err := startServer(serverSpec{key: h.key, boot: boots, maxPeers: 20,
						listen: listen, role: "honest"})
					if err == nil {
						advMu.Lock()
						all = append(all, nh)
						advMu.Unlock()
						byID[s.ID()] = nh
					}
				}(h, listen)
			}
		}
		record(el)
	}
	if o.scenario == "static-outage" {
		for _, s := range static {
			holder := "none"
			for _, p := range victimRef[0].srv.Peers() {
				if p.ID() == s.ID() {
					if p.Inbound() && advDial.has(p.RemoteAddr().String()) {
						holder = "adversary"
					} else {
						holder = "honest"
					}
				}
			}
			ev.row(seed, o.scenario, "static_slot_holder", holder)
		}
	}
	pc, tab, af := count()
	fmt.Printf("conn seed=%d scenario=%s out(h/a)=%d/%d in(h/a)=%d/%d table=%d adv=%.2f\n",
		seed, o.scenario, pc.outH, pc.outA, pc.inH, pc.inA, tab, af)
	return nil
}
