package p2pnet_test

import (
	"bytes"
	"context"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/forkid"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params"

	"github.com/pulsechainlite/pulselite/internal/p2pnet"
)

// These tests run a real Node and connect hostile peers to it over RLPx.
// A hostile peer can crash a process, so each case runs in a child process:
// the parent test fails if the child panics or exits non-zero.

const (
	hostileEnv = "PULSELITE_HOSTILE_PEER_CASE"
	hostileOK  = "HOSTILE-PEER-CASE-OK"
	networkID  = 369
)

func TestHostilePeerWrongResponseType(t *testing.T) { runHostileCase(t, "wrong-type") }

func TestHostilePeerAnswersOtherPeersRequest(t *testing.T) { runHostileCase(t, "other-peer") }

func runHostileCase(t *testing.T, name string) {
	if c := os.Getenv(hostileEnv); c != "" {
		if c == name {
			childCase(t, name)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), hostileEnv+"="+name)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil || !strings.Contains(out.String(), hostileOK) {
		var lines []string
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.HasPrefix(l, "panic:") || strings.Contains(l, "interface conversion") ||
				strings.Contains(l, "hostile_peer_test.go") || strings.HasPrefix(l, "--- FAIL") {
				lines = append(lines, l)
			}
		}
		t.Fatalf("node did not survive the hostile peer (child: %v)\n%s", err, strings.Join(lines, "\n"))
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, hostileOK) {
			t.Log(strings.TrimSpace(l))
		}
	}
}

// childCase runs one scenario against a real node. It returns normally only
// if AccountRange returned an error and the node still serves its peers.
func childCase(t *testing.T, name string) {
	genesis := core.DefaultPulseChainGenesisBlock().ToBlock()
	dir := t.TempDir()
	nodeKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveECDSA(filepath.Join(dir, "nodekey"), nodeKey); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	node, err := p2pnet.New(p2pnet.Config{
		DataDir:    dir,
		ListenPort: port,
		MaxPeers:   10,
		NetworkID:  networkID,
		Chain:      params.PulseChainConfig,
		Genesis:    genesis,
		Name:       "pulselite-test",
		Head:       func() *types.Header { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	defer node.Stop()
	target := enode.NewV4(&nodeKey.PublicKey, net.IPv4(127, 0, 0, 1), port, 0)

	// stolen carries request IDs that the honest peer received.
	stolen := make(chan uint64, 16)
	var peers int
	switch name {
	case "wrong-type":
		// Answer our own GetAccountRange with ByteCodes, same request ID.
		startPeer(t, target, genesis, func(rw p2p.MsgReadWriter, id uint64) error {
			return p2p.Send(rw, snap.ByteCodesMsg, &snap.ByteCodesPacket{ID: id, Codes: [][]byte{{0x60}}})
		}, nil)
		peers = 1
	case "other-peer":
		// The honest peer never answers but reveals its request IDs. The
		// attacker ignores its own requests and answers the honest peer's.
		startPeer(t, target, genesis, func(_ p2p.MsgReadWriter, id uint64) error {
			stolen <- id
			return nil
		}, nil)
		startPeer(t, target, genesis, func(p2p.MsgReadWriter, uint64) error { return nil },
			func(rw p2p.MsgReadWriter) error {
				for id := range stolen {
					if err := p2p.Send(rw, snap.ByteCodesMsg, &snap.ByteCodesPacket{ID: id, Codes: [][]byte{{0x60}}}); err != nil {
						return err
					}
				}
				return nil
			})
		peers = 2
	default:
		t.Fatalf("unknown case %q", name)
	}
	waitPeers(t, node, peers)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := node.AccountRange(ctx, common.Hash{1}, common.Hash{2})
	if err == nil {
		t.Fatalf("AccountRange accepted a hostile response: %+v", res)
	}
	e, s := node.PeerCount()
	fmt.Printf("%s case=%s AccountRange err=%q peers eth=%d snap=%d\n", hostileOK, name, err, e, s)
}

// startPeer connects a peer that passes the node's eth/68 status check and
// speaks snap/1. onRequest handles every GetAccountRange the node sends it;
// extra, if set, runs on the snap connection alongside the read loop.
func startPeer(t *testing.T, target *enode.Node, genesis *types.Block,
	onRequest func(rw p2p.MsgReadWriter, id uint64) error, extra func(rw p2p.MsgReadWriter) error) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	srv := &p2p.Server{Config: p2p.Config{
		PrivateKey:  key,
		MaxPeers:    1,
		NoDiscovery: true,
		ListenAddr:  "",
		Name:        "hostile",
		Protocols: []p2p.Protocol{
			{Name: eth.ProtocolName, Version: eth.ETH68, Length: 17, Run: func(_ *p2p.Peer, rw p2p.MsgReadWriter) error {
				return runEth(rw, genesis)
			}},
			{Name: snap.ProtocolName, Version: snap.SNAP1, Length: 8, Run: func(_ *p2p.Peer, rw p2p.MsgReadWriter) error {
				if extra != nil {
					go extra(rw)
				}
				return runSnap(rw, onRequest)
			}},
		},
	}}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	srv.AddPeer(target)
}

func runEth(rw p2p.MsgReadWriter, genesis *types.Block) error {
	status := &eth.StatusPacket68{
		ProtocolVersion: eth.ETH68,
		NetworkID:       networkID,
		TD:              new(big.Int),
		Head:            genesis.Hash(),
		Genesis:         genesis.Hash(),
		ForkID:          forkid.NewID(params.PulseChainConfig, genesis, 30_000_000, uint64(time.Now().Unix())),
	}
	errc := make(chan error, 1)
	go func() { errc <- p2p.Send(rw, eth.StatusMsg, status) }()
	msg, err := rw.ReadMsg()
	if err != nil {
		return err
	}
	if msg.Code != eth.StatusMsg {
		return fmt.Errorf("first message is not status (code %d)", msg.Code)
	}
	msg.Discard()
	if err := <-errc; err != nil {
		return err
	}
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		msg.Discard()
	}
}

func runSnap(rw p2p.MsgReadWriter, onRequest func(rw p2p.MsgReadWriter, id uint64) error) error {
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if msg.Code == snap.GetAccountRangeMsg {
			var req snap.GetAccountRangePacket
			if err := msg.Decode(&req); err != nil {
				return err
			}
			if err := onRequest(rw, req.ID); err != nil {
				return err
			}
			continue
		}
		msg.Discard()
	}
}

func waitPeers(t *testing.T, node *p2pnet.Node, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if e, s := node.PeerCount(); e >= want && s >= want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	e, s := node.PeerCount()
	t.Fatalf("peers did not connect: eth=%d snap=%d, want %d", e, s, want)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
