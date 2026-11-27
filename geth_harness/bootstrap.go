package main

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"time"

	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

type bootstrapOpts struct {
	honest, boot, lookups int
	seeds, captured       []int64
	delivery              string
	trials, pool          int
	joinLookups           int
	down                  float64
	out, tmp              string
}

func choose(n, k int) float64 {
	if k < 0 || k > n {
		return 0
	}
	r := 1.0
	for i := 0; i < k; i++ {
		r = r * float64(n-i) / float64(i+1)
	}
	return r
}

func deadRecord(n *node, seq uint64) (*enode.Node, error) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	var r enr.Record
	r.Set(enr.IP(net.IPv4(127, 0, 0, 1)))
	r.Set(enr.UDP(port))
	r.SetSeq(seq)
	if err := enode.SignV4(&r, n.key); err != nil {
		return nil, err
	}
	return enode.New(enode.ValidSchemes, &r)
}

func runBootstrap(o bootstrapOpts) error {
	out, err := newCSV(o.out, []string{
		"seed", "delivery", "boot", "captured", "down", "trial", "pool",
		"honest_contacted_refresh", "honest_contacted_end", "no_honest_refresh",
		"no_honest_end", "first_honest_ms", "table_size", "table_honest",
		"table_adversarial", "pred_configured_order", "pred_uniform"})
	if err != nil {
		return err
	}
	defer out.close()
	for _, seed := range o.seeds {
		if err := bootstrapSeed(o, seed, out); err != nil {
			return err
		}
	}
	return nil
}

func bootstrapSeed(o bootstrapOpts, seed int64, out *csvOut) error {
	rng := rand.New(rand.NewSource(seed))
	cfg := discover.Config{}
	nw, err := buildNetwork(rng, o.honest, o.boot, o.lookups, cfg)
	if err != nil {
		return err
	}
	defer nw.close()

	cmax := 0
	for _, c := range o.captured {
		if int(c) > cmax {
			cmax = int(c)
		}
	}

	var advNodes []*node
	forged := map[int]*node{}
	for i := 0; i < cmax && i < len(nw.boots); i++ {
		a, err := startNode(nw.boots[i].key, nil, nil, "adv-boot", cfg)
		if err != nil {
			return err
		}
		forged[i] = a
		advNodes = append(advNodes, a)
	}
	for i := 0; i < o.pool; i++ {
		a, err := startNode(keyFrom(rng), nil, nil, "adv-pool", cfg)
		if err != nil {
			return err
		}
		advNodes = append(advNodes, a)
	}
	defer func() {
		for _, a := range advNodes {
			a.close()
		}
	}()
	advAddr := map[netip.AddrPort]bool{}
	for _, a := range advNodes {
		advAddr[a.addr] = true
	}
	for _, a := range advNodes {
		for _, b := range advNodes {
			if a != b {
				a.udp.AddKnownNode(b.rec())
			}
		}
	}
	honestAddr := map[netip.AddrPort]bool{}
	for _, h := range nw.honest {
		honestAddr[h.addr] = true
	}

	for _, c64 := range o.captured {
		c := int(c64)
		for trial := 0; trial < o.trials; trial++ {

			var cfgBoot []*enode.Node
			uncaptured := []int{}
			for i := c; i < len(nw.boots); i++ {
				uncaptured = append(uncaptured, i)
			}
			rng.Shuffle(len(uncaptured), func(i, j int) { uncaptured[i], uncaptured[j] = uncaptured[j], uncaptured[i] })
			nDown := int(o.down * float64(len(uncaptured)))
			offline := map[int]bool{}
			for _, i := range uncaptured[:nDown] {
				offline[i] = true
			}
			for i, b := range nw.boots {
				switch {
				case i < c && o.delivery == "list":
					cfgBoot = append(cfgBoot, forged[i].rec())
				case offline[i]:
					d, err := deadRecord(b, b.seq())
					if err != nil {
						return err
					}
					cfgBoot = append(cfgBoot, d)
				default:
					cfgBoot = append(cfgBoot, b.rec())
				}
			}
			db, _ := enode.OpenDB("")
			if o.delivery == "db" {
				for i := 0; i < c; i++ {
					r := forged[i].rec()
					db.UpdateNode(r)
					db.UpdateLastPongReceived(r.ID(), r.IPAddr(), time.Now())
				}
			}
			start := time.Now()
			v, err := startNode(keyFrom(rng), db, cfgBoot, "joiner", cfg)
			if err != nil {
				return err
			}
			contacted := func() (int, float64) {
				n := 0
				firstMs := -1.0
				for _, h := range nw.honest {
					if h.conn.count(v.addr) > 0 {
						n++
						if t, ok := h.conn.firstAt(v.addr); ok {
							d := ms(t.Sub(start))
							if firstMs < 0 || d < firstMs {
								firstMs = d
							}
						}
					}
				}
				return n, firstMs
			}
			time.Sleep(3 * time.Second)
			atRefresh, _ := contacted()
			for i := 0; i < o.joinLookups; i++ {
				var t enode.ID
				rng.Read(t[:])
				v.udp.Lookup(t)
			}
			time.Sleep(500 * time.Millisecond)
			atEnd, firstMs := contacted()
			tab := v.udp.AllNodes()
			th, ta := 0, 0
			for _, r := range tab {
				ep := endpointOf(r)
				if honestAddr[ep] {
					th++
				} else if advAddr[ep] {
					ta++
				}
			}
			v.close()
			predOrder := 0
			if c >= 3 {
				predOrder = 1
			}
			out.row(seed, o.delivery, len(nw.boots), c, o.down, trial, o.pool,
				atRefresh, atEnd, atRefresh == 0, atEnd == 0, firstMs, len(tab), th, ta,
				predOrder, choose(c, 3)/choose(len(nw.boots), 3))
			fmt.Printf("bootstrap seed=%d delivery=%s B=%d c=%d down=%.2f trial=%d honest contacted: refresh %d end %d, table %d (honest %d, adversarial %d)\n",
				seed, o.delivery, len(nw.boots), c, o.down, trial, atRefresh, atEnd, len(tab), th, ta)
		}
	}
	return nil
}
