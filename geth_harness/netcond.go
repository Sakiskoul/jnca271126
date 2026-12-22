package main

import (
	"math/rand"
	"net"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

type netcondOpts struct {
	honest   int
	boot     int
	lookups  int
	observe  time.Duration
	sample   time.Duration
	seed     int64
	out      string
	label    string
	ip       string
	serve    bool
	bootOut  string
	bootFile string
}

func (o netcondOpts) bindIP() net.IP {
	if o.ip != "" {
		if ip := net.ParseIP(o.ip); ip != nil {
			return ip
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func runNetcond(o netcondOpts) error {
	rng := rand.New(rand.NewSource(o.seed))
	cfg := discover.Config{}
	if o.serve {
		return netcondServe(o, rng, cfg)
	}
	if o.bootFile != "" {
		return netcondJoin(o, rng, cfg)
	}
	nw, err := buildNetworkAt(rng, o.honest, o.boot, 3, cfg, o.bindIP())
	if err != nil {
		return err
	}
	defer nw.close()
	join, err := startNodeAt(keyFrom(rng), nil, nw.bootRecords(), "join", cfg, o.bindIP(), 0)
	if err != nil {
		return err
	}
	defer join.close()
	targets := make([]enode.ID, 0, len(nw.honest))
	for _, n := range nw.honest {
		targets = append(targets, n.id())
	}
	return netcondSample(o, join, targets)
}

func netcondServe(o netcondOpts, rng *rand.Rand, cfg discover.Config) error {
	nw, err := buildNetworkAt(rng, o.honest, o.boot, 3, cfg, o.bindIP())
	if err != nil {
		return err
	}
	defer nw.close()
	var b strings.Builder
	for _, r := range nw.bootRecords() {
		b.WriteString(r.String())
		b.WriteString("\n")
	}
	if err := os.WriteFile(o.bootOut, []byte(b.String()), 0o644); err != nil {
		return err
	}
	time.Sleep(o.observe)
	return nil
}

func netcondJoin(o netcondOpts, rng *rand.Rand, cfg discover.Config) error {
	b, err := os.ReadFile(o.bootFile)
	if err != nil {
		return err
	}
	boot, err := parseBootnodes(strings.Split(string(b), "\n"))
	if err != nil {
		return err
	}
	join, err := startNodeAt(keyFrom(rng), nil, boot, "join", cfg, o.bindIP(), 0)
	if err != nil {
		return err
	}
	defer join.close()
	return netcondSample(o, join, nil)
}

func netcondSample(o netcondOpts, join *node, targets []enode.ID) error {
	out, err := newCSV(o.out, []string{"label", "t_s", "table", "live", "lookups_tried", "lookups_hit"})
	if err != nil {
		return err
	}
	defer out.close()
	rng := rand.New(rand.NewSource(o.seed + 1))
	start := time.Now()
	for time.Since(start) < o.observe {
		time.Sleep(o.sample)
		t := int(time.Since(start).Seconds())
		total, live := 0, 0
		for _, b := range join.udp.Nodes() {
			for _, e := range b {
				total++
				if e.Live {
					live++
				}
			}
		}
		tried, hit := 0, 0
		for i := 0; i < o.lookups; i++ {
			tried++
			if len(targets) > 0 {
				tgt := targets[rng.Intn(len(targets))]
				for _, r := range join.udp.Lookup(tgt) {
					if r.ID() == tgt {
						hit++
						break
					}
				}
			} else {
				var tgt enode.ID
				rng.Read(tgt[:])
				if len(join.udp.Lookup(tgt)) > 0 {
					hit++
				}
			}
		}
		out.row(o.label, t, total, live, tried, hit)
	}
	return nil
}
