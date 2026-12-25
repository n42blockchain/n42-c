// Optional mixed-client regression. Build in the sibling's Go module (see README).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/golang/snappy"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ms "github.com/multiformats/go-multistream"
	"github.com/n42blockchain/N42/common/block"
	"github.com/n42blockchain/N42/lib/kv"
	"github.com/n42blockchain/N42/lib/kv/memdb"
	"github.com/n42blockchain/N42/lib/rlp"
	"github.com/n42blockchain/N42/modules"
	"github.com/n42blockchain/N42/modules/rawdb"
	pb "github.com/n42blockchain/N42/proto/sync_pb"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func negotiate(c io.ReadWriteCloser, name string) {
	m := ms.NewMultistreamMuxer[string]()
	m.AddHandler(name, func(string, io.ReadWriteCloser) error { return nil })
	_, _, err := m.Negotiate(c)
	check(err)
}

func request(s io.Reader, size uint64) []byte {
	r := bufio.NewReader(s)
	n, err := binary.ReadUvarint(r)
	check(err)
	msg, err := io.ReadAll(snappy.NewReader(r))
	check(err)
	if n != size || uint64(len(msg)) != size {
		panic("wrong request length")
	}
	return msg
}

func main() {
	const prefix = "../n42-ra/testdata/recorded/requests"
	const head = "follow:7:0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96"
	if len(os.Args) != 2 {
		panic("expected the VM build directory")
	}
	dir := os.Args[1]
	bodies, err := exec.Command(dir+"/peer_sync_test", prefix, "--emit-range").Output()
	check(err)
	key, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	check(err)
	raw, err := pub.Raw()
	check(err)
	transport, err := noise.New(noise.ID, key, []upgrader.StreamMuxer{{ID: yamux.ID, Muxer: yamux.DefaultTransport}})
	check(err)

	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check(err)
	server := os.NewFile(uintptr(pair[0]), "server")
	client := os.NewFile(uintptr(pair[1]), "client")
	conn, err := net.FileConn(server)
	check(err)
	server.Close()
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dir+"/n42-c", "peer-sync", prefix+"-genesis.json", fmt.Sprintf("noise:0x%x", raw), head)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, &out, os.Stderr
	check(cmd.Start())
	client.Close()

	negotiate(conn, noise.ID)
	secure, err := transport.SecureInbound(ctx, conn, "")
	check(err)
	negotiate(secure, yamux.ID)
	mux, err := yamux.DefaultTransport.NewConn(secure, true, nil)
	check(err)
	defer mux.Close()
	accept := func(name string) io.ReadWriteCloser {
		s, err := mux.AcceptStream()
		check(err)
		negotiate(s, name)
		return s
	}

	modules.N42Init()
	kv.ChaindataTablesCfg = modules.N42TableCfg
	db := memdb.New(os.TempDir())
	defer db.Close()
	input := bytes.NewReader(bodies)
	var digest [5]byte
	appendBlock := func(height uint64) {
		_, err := io.ReadFull(input, digest[:])
		check(err)
		n, err := binary.ReadUvarint(input)
		check(err)
		data := make([]byte, n)
		_, err = io.ReadFull(snappy.NewReader(input), data)
		check(err)
		var b block.Block
		check(rlp.DecodeBytes(data, &b))
		if b.Number64().Uint64() != height {
			panic("wrong recorded height")
		}
		check(db.Update(ctx, func(tx kv.RwTx) error {
			check(rawdb.WriteCanonicalHash(tx, b.Hash(), height))
			check(rawdb.WriteBlock(tx, &b))
			rawdb.WriteHeadBlockHash(tx, b.Hash())
			return nil
		}))
	}
	for i := uint64(1); i <= 6; i++ {
		appendBlock(i)
	}
	serveStatus := func() {
		s := accept("/rpc/status/1/ssz_snappy")
		var status pb.Status
		check(status.UnmarshalSSZ(request(s, 72)))
		g := status.GenesisHash
		if fmt.Sprintf("%016x%016x%016x%016x", g.Hi.Hi, g.Hi.Lo, g.Lo.Hi, g.Lo.Lo) !=
			"3e874ff52d8bb06af1566c15ab1d7da40ba0fba5cca9b1b62598dde856b2cc0e" || status.CurrentHeight.Lo.Lo != 0 {
			panic("wrong status")
		}
		check(db.View(ctx, func(tx kv.Tx) error {
			status.CurrentHeight.Lo.Lo = *rawdb.ReadCurrentFullBlockNumber(tx)
			return nil
		}))
		data, err := status.MarshalSSZ()
		check(err)
		_, err = s.Write(binary.AppendUvarint([]byte{0}, uint64(len(data))))
		check(err)
		w := snappy.NewBufferedWriter(s)
		_, err = w.Write(data)
		check(err)
		check(w.Close())
		check(s.Close())
	}
	serveStatus()
	s := accept("/ipfs/id/1.0.0")
	if n, err := io.Copy(io.Discard, s); err != nil || n != 0 {
		panic("expected empty identify request")
	}
	k, err := crypto.MarshalPublicKey(pub)
	check(err)
	_, err = s.Write(append([]byte{byte(len(k) + 2), 10, byte(len(k))}, k...))
	check(err)
	check(s.Close())
	serve := func(start, count uint64) {
		s := accept("/rpc/bodies_by_range/1/ssz_snappy")
		var q pb.BodiesByRangeRequest
		check(q.UnmarshalSSZ(request(s, 52)))
		if q.StartBlockNumber.Lo.Lo != start || q.Count != count || q.Step != 1 {
			panic("wrong range")
		}
		check(db.View(ctx, func(tx kv.Tx) error {
			for i := start; i < start+count; i++ {
				b, err := rawdb.ReadBlockByNumber(tx, i)
				check(err)
				if b == nil {
					panic("missing canonical block")
				}
				data, err := rlp.EncodeToBytes(b)
				check(err)
				_, err = s.Write(binary.AppendUvarint(digest[:], uint64(len(data))))
				check(err)
				w := snappy.NewBufferedWriter(s)
				_, err = w.Write(data)
				check(err)
				check(w.Close())
			}
			return nil
		}))
		check(s.Close())
	}
	serve(1, 6)
	appendBlock(7)
	serveStatus()
	serve(7, 1)
	check(cmd.Wait())
	if out.String() != "{\"importedHeight\":6,\"checkedTransactions\":3}\n" {
		panic(out.String())
	}
	fmt.Print(out.String())
}
