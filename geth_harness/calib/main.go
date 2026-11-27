package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
	"github.com/ethereum/go-ethereum/rlp"
)

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func main() {
	key, _ := crypto.GenerateKey()
	var r enr.Record
	r.Set(enr.IP(net.IPv4(203, 0, 113, 7)))
	r.Set(enr.UDP(30303))
	r.Set(enr.TCP(30303))
	r.SetSeq(1700000000000)
	if err := enode.SignV4(&r, key); err != nil {
		panic(err)
	}
	blob, _ := rlp.EncodeToBytes(&r)
	const reps, runs = 2000, 9
	var verify, hashes []float64
	for run := 0; run < runs; run++ {
		start := time.Now()
		for i := 0; i < reps; i++ {
			var rec enr.Record
			if err := rlp.DecodeBytes(blob, &rec); err != nil {
				panic(err)
			}
			if _, err := enode.New(enode.ValidSchemes, &rec); err != nil {
				panic(err)
			}
		}
		verify = append(verify, float64(time.Since(start).Nanoseconds())/reps/1000)
		var buf [32]byte
		start = time.Now()
		const hreps = 2000000
		for i := 0; i < hreps; i++ {
			buf = sha256.Sum256(buf[:])
		}
		hashes = append(hashes, float64(time.Since(start).Nanoseconds())/hreps)
	}
	fmt.Fprintf(os.Stdout, "{\"go\": \"%s\", \"goarch\": \"%s\", \"record_bytes\": %d, "+
		"\"t0_us_median\": %.3f, \"t0_us_min\": %.3f, \"t0_us_max\": %.3f, "+
		"\"t_hash_ns_median\": %.3f, \"t_hash_ns_min\": %.3f, \"t_hash_ns_max\": %.3f, \"runs\": %d}\n",
		runtime.Version(), runtime.GOARCH, len(blob), median(verify), minf(verify), maxf(verify),
		median(hashes), minf(hashes), maxf(hashes), runs)
}

func minf(x []float64) float64 { s := append([]float64(nil), x...); sort.Float64s(s); return s[0] }
func maxf(x []float64) float64 { s := append([]float64(nil), x...); sort.Float64s(s); return s[len(s)-1] }
