package discover

import (
	"fmt"
	"net"
	"testing"

	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
)

func hermesRecord(id enode.ID, ip net.IP, seq uint64) *enode.Node {
	var r enr.Record
	r.Set(enr.IP(ip))
	r.Set(enr.UDP(30303))
	r.SetSeq(seq)
	return enode.SignNull(&r, id)
}

func hermesAdd(tab *Table, n *enode.Node) {
	tab.mutex.Lock()
	tab.handleAddNode(addNodeOp{node: n})
	tab.mutex.Unlock()
}

func hermesCount(tab *Table) int {
	tab.mutex.Lock()
	defer tab.mutex.Unlock()
	c := 0
	for _, b := range tab.buckets {
		c += len(b.entries)
	}
	return c
}

func TestHermesIPLimits(t *testing.T) {
	for _, prefixes := range []int{1, 2, 4, 8, 16} {
		tab, db := newInactiveTestTable(newPingRecorder(), Config{})
		self := tab.self().ID()

		var honest []*enode.Node
		n := 0
		for _, c := range []struct{ d, k int }{{256, 16}, {255, 16}, {254, 8}} {
			for i := 0; i < c.k; i++ {
				ip := net.IPv4(45, byte(10+n/200), byte(n%200), 7)
				honest = append(honest, hermesRecord(idAtDistance(self, c.d), ip, 5))
				n++
			}
		}
		for _, h := range honest {
			hermesAdd(tab, h)
		}
		stored := hermesCount(tab)

		replaced := 0
		for i, h := range honest {
			p := i % prefixes
			ip := net.IPv4(203, byte(p), 113, byte(1+i/prefixes))
			forged := hermesRecord(h.ID(), ip, 6)
			hermesAdd(tab, forged)
			if cur := tab.getNode(h.ID()); cur != nil && cur.IPAddr() == forged.IPAddr() {
				replaced++
			}
		}
		fmt.Printf("RESULT prefixes=%d stored=%d replaced=%d\n", prefixes, stored, replaced)

		db.Close()
	}
}
