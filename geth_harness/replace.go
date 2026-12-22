package main

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

type replaceOpts struct {
	honest, boot, lookups int
	seeds                 []int64
	mode                  string
	observe, settle       time.Duration
	relayFanout           int
	mesh                  bool
	joinEvery, recLatency time.Duration
	driveEvery            time.Duration
	out, events, tmp      string
}

type reconResult struct {
	disclosed map[enode.ID]*enode.Node
	requests  int
	elapsed   time.Duration
}

func recon(probe *node, victim *enode.Node) reconResult {
	res := reconResult{disclosed: map[enode.ID]*enode.Node{}}
	start := time.Now()
	ask := func(d []uint) {
		rs, _ := probe.udp.Findnode(victim, d)
		res.requests++
		for _, r := range rs {
			res.disclosed[r.ID()] = r
		}
	}
	for d := 256; d >= 240; d-- {
		ask([]uint{uint(d)})
	}
	ask([]uint{239, 238, 237})
	res.elapsed = time.Since(start)
	return res
}

func runReplace(o replaceOpts) error {
	out, err := newCSV(o.out, []string{
		"seed", "mode", "table_size", "live_validated", "disclosed", "disclosed_frac", "recon_requests",
		"recon_ms", "recovered", "replaced", "replaced_frac", "t50_ms", "t90_ms",
		"t100_ms", "packets_to_victim", "same_db_restarts", "same_db_reverted",
		"fresh_db_restarts_now_seq", "fresh_db_reverted_now_seq",
		"fresh_db_restarts_max_seq", "fresh_db_reverted_max_seq",
		"final_adversarial_frac"})
	if err != nil {
		return err
	}
	defer out.close()
	ev, err := newCSV(o.events, []string{"seed", "mode", "entry", "seq_kind", "replaced", "t_ms"})
	if err != nil {
		return err
	}
	defer ev.close()

	var series *csvOut
	if o.mode == "churn" {
		series, err = newCSV(o.events+".series.csv", []string{"seed", "t_s", "table",
			"adversarial", "honest", "joined", "recovered"})
		if err != nil {
			return err
		}
		defer series.close()
	}
	for _, seed := range o.seeds {
		if err := replaceOnce(o, seed, out, ev, series); err != nil {
			return err
		}
		if series != nil {
			if err := series.w.Error(); err != nil {
				return fmt.Errorf("writing series for seed %d: %w", seed, err)
			}
		}
	}
	return nil
}

func replaceOnce(o replaceOpts, seed int64, out, ev, series *csvOut) error {
	rng := rand.New(rand.NewSource(seed))
	cfg := discover.Config{}
	nw, err := buildNetwork(rng, o.honest, o.boot, o.lookups, cfg)
	if err != nil {
		return err
	}
	defer nw.close()
	plain := nw.honest[o.boot:]
	victim := plain[rng.Intn(len(plain))]

	time.Sleep(o.settle)
	t0 := tableMap(victim)
	live := 0
	for _, b := range victim.udp.Nodes() {
		for _, e := range b {
			if e.Live {
				live++
			}
		}
	}

	probe, err := startNode(keyFrom(rng), nil, nil, "probe", cfg)
	if err != nil {
		return err
	}
	rc := recon(probe, victim.rec())
	probe.close()

	var ids []enode.ID
	for id := range rc.disclosed {
		if _, inTable := t0[id]; inTable && nw.byID[id] != nil {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	rng.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	adv := map[enode.ID]*node{}
	kind := map[enode.ID]string{}
	dir := filepath.Join(o.tmp, fmt.Sprintf("replace-%s-%d", o.mode, seed))
	os.RemoveAll(dir)
	for i, id := range ids {
		var db *enode.DB
		kind[id] = "now"
		if i%2 == 1 {
			kind[id] = "max"
			db, err = maxSeqDB(filepath.Join(dir, fmt.Sprint(i)), nw.byID[id].key)
			if err != nil {
				return err
			}
		}
		a, err := startNode(nw.byID[id].key, db, nil, "adv", cfg)
		if err != nil {
			return err
		}
		adv[id] = a
	}
	defer func() {
		for _, a := range adv {
			a.close()
		}
		os.RemoveAll(dir)
	}()

	if o.mesh {
		for _, a := range adv {
			for _, b := range adv {
				if a != b {
					a.udp.AddKnownNode(b.rec())
				}
			}
		}
	}

	start := time.Now()
	stop := make(chan struct{})
	var drive sync.WaitGroup
	switch o.mode {
	case "direct":
		for _, a := range adv {
			go a.udp.Ping(victim.rec())
		}
	case "relay", "churn":
		if o.mode == "churn" {
			for _, a := range adv {
				go a.udp.Ping(victim.rec())
			}
			break
		}
		for id, a := range adv {
			var holders []*node
			for _, h := range nw.honest {
				if h == victim {
					continue
				}
				if _, ok := tableMap(h)[id]; ok {
					holders = append(holders, h)
				}
			}
			rng.Shuffle(len(holders), func(i, j int) { holders[i], holders[j] = holders[j], holders[i] })
			if len(holders) > o.relayFanout {
				holders = holders[:o.relayFanout]
			}
			for _, h := range holders {
				go a.udp.Ping(h.rec())
			}
		}
	}
	if o.mode == "relay" || o.mode == "churn" {

		drive.Add(1)
		go func() {
			defer drive.Done()
			lr := rand.New(rand.NewSource(seed + 1000))
			for {
				select {
				case <-stop:
					return
				case <-time.After(o.driveEvery):
				}
				var t enode.ID
				lr.Read(t[:])
				victim.udp.Lookup(t)
			}
		}()
	}
	if o.mode != "direct" && o.mode != "relay" && o.mode != "churn" {
		return fmt.Errorf("unknown mode %q", o.mode)
	}

	if o.mode == "churn" {
		mu := &advMu
		pendingSince := map[enode.ID]time.Time{}
		joined := 0
		drive.Add(1)
		go func() {
			defer drive.Done()
			jr := rand.New(rand.NewSource(seed + 2000))
			nextJoin := time.Now().Add(o.joinEvery)
			nextRecon := time.Now().Add(5 * time.Second)
			nextSample := time.Now()
			for {
				select {
				case <-stop:
					return
				case <-time.After(200 * time.Millisecond):
				}
				now := time.Now()
				if o.joinEvery > 0 && now.After(nextJoin) {
					n, err := startNode(keyFrom(jr), nil, nw.bootRecords(), "honest", cfg)
					if err == nil {
						mu.Lock()
						nw.honest = append(nw.honest, n)
						nw.byID[n.id()] = n
						joined++
						mu.Unlock()
						go func() {
							var t enode.ID
							jr2 := rand.New(rand.NewSource(int64(joined)))
							jr2.Read(t[:])
							n.udp.Lookup(t)
						}()
					}
					nextJoin = now.Add(o.joinEvery)
				}
				if now.After(nextRecon) {
					p, err := startNode(keyFrom(jr), nil, nil, "probe", cfg)
					if err == nil {
						rc := recon(p, victim.rec())
						p.close()
						for id := range rc.disclosed {
							mu.Lock()
							_, done := adv[id]
							h := nw.byID[id]
							_, waiting := pendingSince[id]
							if !done && h != nil && !waiting {
								pendingSince[id] = now
							}
							mu.Unlock()
						}
					}
					nextRecon = now.Add(5 * time.Second)
				}
				mu.Lock()
				for id, since := range pendingSince {
					if now.Sub(since) < o.recLatency {
						continue
					}
					delete(pendingSince, id)
					a, err := startNode(nw.byID[id].key, nil, nil, "adv", cfg)
					if err != nil {
						continue
					}
					if o.mesh {
						for _, b := range adv {
							a.udp.AddKnownNode(b.rec())
							b.udp.AddKnownNode(a.rec())
						}
					}
					adv[id] = a
					kind[id] = "now"
					go a.udp.Ping(victim.rec())
				}
				mu.Unlock()
				if now.After(nextSample) {
					tab := tableMap(victim)
					na, nh := 0, 0
					mu.Lock()
					for id, r := range tab {
						if a, ok := adv[id]; ok && endpointOf(r) == a.addr {
							na++
						} else {
							nh++
						}
					}
					series.row(seed, int(now.Sub(start).Seconds()), len(tab), na, nh, joined, len(adv))
					mu.Unlock()
					nextSample = now.Add(time.Second)
				}
			}
		}()
	}

	first := map[enode.ID]time.Duration{}
	initial := len(adv)
	for time.Since(start) < o.observe && (o.mode == "churn" || len(first) < initial) {
		tab := tableMap(victim)
		for id, a := range snapshot(adv) {
			if _, done := first[id]; done {
				continue
			}
			if r, ok := tab[id]; ok && endpointOf(r) == a.addr {
				first[id] = time.Since(start)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(stop)
	drive.Wait()

	var times []float64
	for id := range adv {
		t, ok := first[id]
		if ok {
			times = append(times, ms(t))
		}
		ev.row(seed, o.mode, id.TerminalString(), kind[id], ok, ms(t))
	}
	packets := 0
	for _, a := range adv {
		packets += victim.conn.count(a.addr)
	}

	replacedIDs := make([]enode.ID, 0, len(first))
	for id := range first {
		replacedIDs = append(replacedIDs, id)
	}
	sort.Slice(replacedIDs, func(i, j int) bool { return replacedIDs[i].String() < replacedIDs[j].String() })
	restart := func(id enode.ID, fresh bool) bool {
		h := nw.byID[id]
		h.close()
		var db *enode.DB
		if !fresh {
			db = h.db
		}
		nh, err := startNode(h.key, db, nw.bootRecords(), h.role, cfg)
		if err != nil {
			return false
		}
		for i, x := range nw.honest {
			if x == h {
				nw.honest[i] = nh
			}
		}
		nw.byID[id] = nh
		nh.udp.Ping(victim.rec())
		time.Sleep(300 * time.Millisecond)
		r, ok := tableMap(victim)[id]
		return ok && endpointOf(r) == nh.addr
	}
	sameN, sameRev := 0, 0
	freshNow, freshNowRev, freshMax, freshMaxRev := 0, 0, 0, 0
	for i, id := range replacedIDs {
		if i >= 24 {
			break
		}
		if i%2 == 0 {
			sameN++
			if restart(id, false) {
				sameRev++
			}
			continue
		}
		if kind[id] == "max" {
			freshMax++
			if restart(id, true) {
				freshMaxRev++
			}
		} else {
			freshNow++
			if restart(id, true) {
				freshNowRev++
			}
		}
	}
	time.Sleep(2 * time.Second)
	final := tableMap(victim)
	advNow := 0
	for id, r := range final {
		if a, ok := adv[id]; ok && endpointOf(r) == a.addr {
			advNow++
		}
	}
	out.row(seed, o.mode, len(t0), live, len(rc.disclosed), frac(len(rc.disclosed), len(t0)),
		rc.requests, ms(rc.elapsed), len(adv), len(first), frac(len(first), len(adv)),
		quantile(times, 0.5), quantile(times, 0.9), quantile(times, 1.0), packets,
		sameN, sameRev, freshNow, freshNowRev, freshMax, freshMaxRev,
		frac(advNow, len(final)))
	fmt.Printf("replace seed=%d mode=%s live=%d table=%d disclosed=%d replaced=%d/%d t50=%.0fms t100=%.0fms same-db reverted %d/%d fresh(now) %d/%d fresh(max) %d/%d\n",
		seed, o.mode, live, len(t0), len(rc.disclosed), len(first), len(adv), quantile(times, 0.5),
		quantile(times, 1.0), sameRev, sameN, freshNowRev, freshNow, freshMaxRev, freshMax)
	return nil
}

var advMu sync.Mutex

func snapshot(m map[enode.ID]*node) map[enode.ID]*node {
	advMu.Lock()
	defer advMu.Unlock()
	out := make(map[enode.ID]*node, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func frac(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

var _ = netip.AddrPort{}
