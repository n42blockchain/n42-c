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
	"github.com/libp2p/go-libp2p/core/sec"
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
	const head = "7:0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96"
	if len(os.Args) != 2 {
		panic("expected the VM build directory")
	}
	dir := os.Args[1]
	checkIdentity(dir)
	bodies, err := exec.Command(dir+"/peer_sync_test", prefix, "--emit-range").Output()
	check(err)
	store, err := os.MkdirTemp("", "n42-peer-")
	check(err)
	defer os.RemoveAll(store)
	modules.N42Init()
	kv.ChaindataTablesCfg = modules.N42TableCfg
	run(dir, prefix, bodies, "follow:"+head, 1, 6, 3, "")
	run(dir, prefix, bodies, "6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b", 1, 6, 2, store)
	run(dir, prefix, bodies, head, 6, 7, 1, store)
}

func pin(pub crypto.PubKey) string {
	raw, err := pub.Raw()
	check(err)
	return fmt.Sprintf("0x%x", raw)
}

func responder(ctx context.Context) (*os.File, crypto.PubKey, func() sec.SecureConn) {
	key, pub, err := crypto.GenerateEd25519Key(rand.Reader)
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
	check(conn.SetDeadline(time.Now().Add(15 * time.Second)))
	return client, pub, func() sec.SecureConn {
		negotiate(conn, noise.ID)
		secure, err := transport.SecureInbound(ctx, conn, "")
		check(err)
		return secure
	}
}

func checkIdentity(dir string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	a, pubA, acceptA := responder(ctx)
	b, pubB, acceptB := responder(ctx)
	cmd := exec.CommandContext(ctx, dir+"/peer_sync_test", "--noise-pair", pin(pubA), pin(pubB))
	cmd.ExtraFiles = []*os.File{a, b}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, os.Stderr
	check(cmd.Start())
	a.Close()
	b.Close()
	first := acceptA()
	defer first.Close()
	second := acceptB()
	defer second.Close()
	check(cmd.Wait())
	if first.RemotePeer() != second.RemotePeer() {
		panic("different sender identities across connections")
	}
	raw, err := first.RemotePublicKey().Raw()
	check(err)
	if !bytes.Equal(append(raw, first.RemotePeer().String()...), out.Bytes()) {
		panic("sender differs from advertised identity")
	}
	fmt.Println("both Noise responders authenticated the advertised sender")
}

func run(dir, prefix string, bodies []byte, target string, start, height, checked uint64, store string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, pub, acceptNoise := responder(ctx)
	cmd := exec.CommandContext(ctx, dir+"/n42-c", "peer-sync", prefix+"-genesis.json", "noise:"+pin(pub), target)
	if store != "" {
		cmd.Args = append(cmd.Args, "--store", store)
	}
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = client, &out, os.Stderr
	check(cmd.Start())
	client.Close()

	secure := acceptNoise()
	defer secure.Close()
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
	for i := uint64(1); i <= height; i++ {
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
	serve(start, height-start+1)
	if store == "" {
		appendBlock(7)
		serveStatus()
		serve(7, 1)
		height++
	}
	check(cmd.Wait())
	if out.String() != fmt.Sprintf("{\"importedHeight\":%d,\"checkedTransactions\":%d}\n", height-1, checked) {
		panic(out.String())
	}
	fmt.Print(out.String())
}
