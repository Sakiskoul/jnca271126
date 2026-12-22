package main

import (
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p/discover"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/syndtr/goleveldb/leveldb"
)

var discard = log.NewLogger(log.DiscardHandler())

type countingConn struct {
	*net.UDPConn
	mu      sync.Mutex
	from    map[netip.AddrPort]int
	first   map[netip.AddrPort]time.Time
	rxBytes int64
	rxPkts  int64
	txBytes int64
	txPkts  int64
}

func (c *countingConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, a, err := c.UDPConn.ReadFromUDPAddrPort(b)
	if err == nil {
		c.mu.Lock()
		if c.from[a] == 0 {
			c.first[a] = time.Now()
		}
		c.from[a]++
		c.rxBytes += int64(n)
		c.rxPkts++
		c.mu.Unlock()
	}
	return n, a, err
}

func (c *countingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	n, err := c.UDPConn.WriteToUDPAddrPort(b, addr)
	c.mu.Lock()
	c.txBytes += int64(n)
	c.txPkts++
	c.mu.Unlock()
	return n, err
}

func (c *countingConn) traffic() (rxB, rxP, txB, txP int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rxBytes, c.rxPkts, c.txBytes, c.txPkts
}

func (c *countingConn) firstAt(a netip.AddrPort) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.first[a]
	return t, ok
}

func (c *countingConn) count(a netip.AddrPort) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.from[a]
}

type node struct {
	key  *ecdsa.PrivateKey
	db   *enode.DB
	ln   *enode.LocalNode
	udp  *discover.UDPv5
	conn *countingConn
	addr netip.AddrPort
	role string
}

func (n *node) id() enode.ID      { return n.ln.ID() }
func (n *node) rec() *enode.Node  { return n.udp.Self() }
func (n *node) close()            { n.udp.Close() }
func (n *node) seq() uint64       { return n.rec().Seq() }
func endpointOf(r *enode.Node) netip.AddrPort {
	ap, _ := r.UDPEndpoint()
	return ap
}

func keyFrom(rng *rand.Rand) *ecdsa.PrivateKey {
	for {
		var b [32]byte
		rng.Read(b[:])
		k, err := crypto.ToECDSA(b[:])
		if err == nil {
			return k
		}
	}
}

func idOf(k *ecdsa.PrivateKey) enode.ID { return enode.PubkeyToIDV4(&k.PublicKey) }

func mintAt(rng *rand.Rand, ref enode.ID, d int) *ecdsa.PrivateKey {
	for {
		k := keyFrom(rng)
		if enode.LogDist(ref, idOf(k)) == d {
			return k
		}
	}
}

func startNode(key *ecdsa.PrivateKey, db *enode.DB, boot []*enode.Node, role string,
	cfg discover.Config) (*node, error) {
	return startNodeAt(key, db, boot, role, cfg, net.IPv4(127, 0, 0, 1), 0)
}

func startNodeAt(key *ecdsa.PrivateKey, db *enode.DB, boot []*enode.Node, role string,
	cfg discover.Config, ip net.IP, port int) (*node, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	cc := &countingConn{UDPConn: conn, from: map[netip.AddrPort]int{},
		first: map[netip.AddrPort]time.Time{}}
	if db == nil {
		db, _ = enode.OpenDB("")
	}
	ln := enode.NewLocalNode(db, key)
	ln.SetStaticIP(ip)
	lport := conn.LocalAddr().(*net.UDPAddr).Port
	ln.SetFallbackUDP(lport)
	cfg.PrivateKey = key
	cfg.Bootnodes = boot
	if cfg.Log == nil {
		cfg.Log = discard
	}
	udp, err := discover.ListenV5(cc, ln, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	addr4, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		udp.Close()
		return nil, fmt.Errorf("not an IPv4 address: %v", ip)
	}
	ap := netip.AddrPortFrom(addr4, uint16(lport))
	return &node{key: key, db: db, ln: ln, udp: udp, conn: cc, addr: ap, role: role}, nil
}

func maxSeqDB(dir string, key *ecdsa.PrivateKey) (*enode.DB, error) {
	db, err := enode.OpenDB(dir)
	if err != nil {
		return nil, err
	}
	db.Close()
	ldb, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		return nil, err
	}
	id := idOf(key)
	k := append([]byte("local:"), id[:]...)
	k = append(k, ':')
	k = append(k, "seq"...)
	buf := make([]byte, binary.MaxVarintLen64)
	buf = buf[:binary.PutUvarint(buf, math.MaxUint64-1)]
	if err := ldb.Put(k, buf, nil); err != nil {
		return nil, err
	}
	ldb.Close()
	return enode.OpenDB(dir)
}

type network struct {
	boots  []*node
	honest []*node
	byID   map[enode.ID]*node
}

func (nw *network) bootRecords() []*enode.Node {
	out := make([]*enode.Node, len(nw.boots))
	for i, b := range nw.boots {
		out[i] = b.rec()
	}
	return out
}

func (nw *network) close() {
	for _, n := range nw.honest {
		n.close()
	}
}

func buildNetwork(rng *rand.Rand, nHonest, nBoot, lookups int, cfg discover.Config) (*network, error) {
	return buildNetworkAt(rng, nHonest, nBoot, lookups, cfg, net.IPv4(127, 0, 0, 1))
}

func buildNetworkAt(rng *rand.Rand, nHonest, nBoot, lookups int, cfg discover.Config, ip net.IP) (*network, error) {
	nw := &network{byID: map[enode.ID]*node{}}
	var bootRecs []*enode.Node
	for i := 0; i < nBoot; i++ {
		n, err := startNodeAt(keyFrom(rng), nil, append([]*enode.Node(nil), bootRecs...), "boot", cfg, ip, 0)
		if err != nil {
			return nil, err
		}
		nw.boots = append(nw.boots, n)
		nw.honest = append(nw.honest, n)
		nw.byID[n.id()] = n
		bootRecs = append(bootRecs, n.rec())
	}
	for i, a := range nw.boots {
		for j, b := range nw.boots {
			if i != j {
				a.udp.Ping(b.rec())
			}
		}
	}
	for i := nBoot; i < nHonest; i++ {
		n, err := startNodeAt(keyFrom(rng), nil, bootRecs, "honest", cfg, ip, 0)
		if err != nil {
			return nil, err
		}
		nw.honest = append(nw.honest, n)
		nw.byID[n.id()] = n
	}

	time.Sleep(4 * time.Second)
	runLookups(nw.honest, lookups, 16, rng)
	time.Sleep(4 * time.Second)
	return nw, nil
}

func runLookups(nodes []*node, per, parallel int, rng *rand.Rand) {
	type job struct {
		n *node
		t enode.ID
	}
	var jobs []job
	for _, n := range nodes {
		for i := 0; i < per; i++ {
			var t enode.ID
			rng.Read(t[:])
			jobs = append(jobs, job{n, t})
		}
	}
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			j.n.udp.Lookup(j.t)
		}(j)
	}
	wg.Wait()
}

func tableMap(n *node) map[enode.ID]*enode.Node {
	out := map[enode.ID]*enode.Node{}
	for _, r := range n.udp.AllNodes() {
		out[r.ID()] = r
	}
	return out
}

type csvOut struct {
	f *os.File
	w *csv.Writer
}

func newCSV(path string, header []string) (*csvOut, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w := csv.NewWriter(f)
	w.Write(header)
	return &csvOut{f, w}, nil
}

func (c *csvOut) row(vals ...interface{}) {
	s := make([]string, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case float64:
			s[i] = strconv.FormatFloat(x, 'f', 4, 64)
		default:
			s[i] = fmt.Sprint(x)
		}
	}
	c.w.Write(s)
	c.w.Flush()
}

func (c *csvOut) close() { c.w.Flush(); c.f.Close() }

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	pos := q * float64(len(s)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	return s[lo] + (s[hi]-s[lo])*(pos-float64(lo))
}
