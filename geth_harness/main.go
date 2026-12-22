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
	fmt.Fprintln(os.Stderr, "usage: hermesharness replace|bootstrap|conn|mainnet|netcond|mintkeys [flags]")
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
	role := fs.String("role", "victim", "mainnet: victim, honest or adversary")
	ipFlag := fs.String("ip", "", "mainnet: this host's public IPv4 address")
	port := fs.Int("port", 30304, "mainnet: base UDP port")
	bootFile := fs.String("bootnodes-file", "", "mainnet: file of ENRs, one per line (default: mainnet V5 bootnodes)")
	victimENR := fs.String("victim-enr", "", "mainnet: the victim's ENR (honest and adversary)")
	keysFile := fs.String("keys", "", "mainnet: file of hex private keys, one per line")
	count := fs.Int("count", 0, "mainnet honest: use only the first N keys (0 = all)")
	sample := fs.Duration("sample", 15*time.Second, "mainnet victim: table snapshot period")
	reconEvery := fs.Duration("recon-every", 20*time.Second, "mainnet adversary: reconnaissance period")
	pingEvery := fs.Duration("ping-every", 10*time.Second, "mainnet honest: period of contact with the victim")
	pingWindow := fs.Duration("ping-window", 0, "mainnet honest: stop announcing after this long (0 = always)")
	replace := fs.Bool("replace", false, "mainnet adversary: offer higher-sequence records for controlled identities")
	replaceAt := fs.Duration("replace-at", 0, "mainnet adversary: delay before replacement begins")
	enrOut := fs.String("enr-out", "", "mainnet victim: file to write the victim's ENR to")
	dists := fs.String("dists", "", "mintkeys: bucket distances to the victim, e.g. 245-252")
	per := fs.Int("per", 2, "mintkeys: keys minted per distance")
	serve := fs.Bool("serve", false, "netcond: run only the honest network and publish boot records to -enr-out")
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
	case "mainnet":
		var boots []string
		if *bootFile != "" {
			var b []byte
			b, err = os.ReadFile(*bootFile)
			if err != nil {
				break
			}
			boots = strings.Split(string(b), "\n")
		}
		err = runMainnet(mainnetOpts{role: *role, ip: *ipFlag, port: *port, bootnodes: boots,
			victimENR: *victimENR, keys: *keysFile, count: *count, observe: *observe,
			sample: *sample, reconEvery: *reconEvery, pingEvery: *pingEvery, pingWindow: *pingWindow,
			replace: *replace, replaceAt: *replaceAt, out: *out, enrOut: *enrOut, label: *events})
	case "netcond":
		sd := int64(1)
		if s := parseSeeds(*seeds); len(s) > 0 {
			sd = s[0]
		}
		err = runNetcond(netcondOpts{honest: *honest, boot: *boot, lookups: *lookups,
			observe: *observe, sample: *sample, seed: sd, out: *out, label: *events,
			ip: *ipFlag, serve: *serve, bootOut: *enrOut, bootFile: *bootFile})
	case "mintkeys":
		err = mintKeysFile(*victimENR, *dists, *per, *out)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
