package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func parseSeeds(s string) []int64 {
	var out []int64
	for _, part := range strings.Split(s, ",") {
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			a, _ := strconv.ParseInt(ab[0], 10, 64)
			b, _ := strconv.ParseInt(ab[1], 10, 64)
			for x := a; x <= b; x++ {
				out = append(out, x)
			}
			continue
		}
		x, err := strconv.ParseInt(part, 10, 64)
		if err == nil {
			out = append(out, x)
		}
	}
	return out
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: hermesharness replace|bootstrap|conn [flags]")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	honest := fs.Int("honest", 120, "honest nodes, boot nodes included")
	boot := fs.Int("boot", 8, "boot nodes")
	lookups := fs.Int("lookups", 3, "extra random lookups per honest node during warm-up")
	seeds := fs.String("seeds", "1", "seeds, e.g. 1-10 or 1,4,7")
	out := fs.String("out", "out.csv", "summary CSV")
	events := fs.String("events", "events.csv", "per-event CSV")
	tmp := fs.String("tmp", os.TempDir(), "scratch directory for node databases")
	mode := fs.String("mode", "direct", "replace: direct or relay")
	observe := fs.Duration("observe", 60*time.Second, "observation window")
	settle := fs.Duration("settle", 60*time.Second, "replace: wait before reconnaissance")
	fanout := fs.Int("fanout", 8, "relay: honest holders contacted per identity")
	drive := fs.Duration("drive", 2*time.Second, "relay: period of the victim's lookups")
	mesh := fs.Bool("mesh", false, "replace: adversary nodes serve each other's records")
	joinEvery := fs.Duration("join-every", 2*time.Second, "churn: interval between honest joins")
	recLatency := fs.Duration("rec-latency", 0, "churn: delay between disclosure and replacement")
	captured := fs.String("captured", "0,3,8", "bootstrap: numbers of captured boot nodes")
	delivery := fs.String("delivery", "list", "bootstrap: none, list or db")
	trials := fs.Int("trials", 10, "bootstrap: joining nodes per setting")
	pool := fs.Int("pool", 256, "bootstrap: minted adversarial nodes")
	joinLookups := fs.Int("join-lookups", 10, "bootstrap: lookups driven after the startup refresh")
	down := fs.Float64("down", 0, "bootstrap: fraction of honest boot nodes that are offline")
	scenario := fs.String("scenario", "baseline", "conn: baseline, dns, static, restart")
	fs.Parse(args)
	var err error
	switch cmd {
	case "replace":
		err = runReplace(replaceOpts{honest: *honest, boot: *boot, lookups: *lookups,
			seeds: parseSeeds(*seeds), mode: *mode, observe: *observe, settle: *settle, relayFanout: *fanout,
			driveEvery: *drive, out: *out, events: *events, tmp: *tmp, mesh: *mesh,
			joinEvery: *joinEvery, recLatency: *recLatency})
	case "bootstrap":
		err = runBootstrap(bootstrapOpts{honest: *honest, boot: *boot, lookups: *lookups,
			seeds: parseSeeds(*seeds), captured: parseSeeds(*captured), delivery: *delivery,
			trials: *trials, pool: *pool, joinLookups: *joinLookups, down: *down,
			out: *out, tmp: *tmp})
	case "conn":
		err = runConn(connOpts{honest: *honest, boot: *boot, seeds: parseSeeds(*seeds),
			scenario: *scenario, observe: *observe, out: *out, events: *events, tmp: *tmp})
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
