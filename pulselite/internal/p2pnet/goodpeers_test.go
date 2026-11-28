package p2pnet

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

func testEnode(t *testing.T, port int) *enode.Node {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return enode.NewV4(&key.PublicKey, net.IP{10, 0, 0, 1}, port, port)
}

func TestGoodPeersPersist(t *testing.T) {
	file := filepath.Join(t.TempDir(), "good-peers.txt")
	g := loadGoodPeers(file)
	a, b := testEnode(t, 30303), testEnode(t, 30304)
	if !g.add(a) || !g.add(b) {
		t.Fatal("new peers not added")
	}
	moved := enode.NewV4(a.Pubkey(), net.IP{10, 0, 0, 2}, 30305, 30305)
	if g.add(moved) {
		t.Fatal("known node ID added twice")
	}
	got := loadGoodPeers(file).nodes()
	if len(got) != 2 || got[0].ID() != b.ID() || got[1].URLv4() != moved.URLv4() {
		t.Fatalf("reloaded %v, want [b, a at its new address]", got)
	}
	for i := 0; i < maxGoodPeers+3; i++ {
		g.add(testEnode(t, 31000+i))
	}
	if n := len(loadGoodPeers(file).nodes()); n != maxGoodPeers {
		t.Fatalf("kept %d peers, want %d", n, maxGoodPeers)
	}
}

// State requests go to eth/69 peers and peers that served state first; other
// requests keep the plain load/latency order.
func TestCandidatesPreferStatePeers(t *testing.T) {
	n := testNode()
	mk := func(id string, latency int64) *peer {
		rw, _ := p2p.MsgPipe()
		pp := &peer{id: id, ethRW: rw, snapRW: rw, connected: time.Now()}
		pp.latency.Store(latency)
		n.peers[id] = pp
		return pp
	}
	fast := mk("fast", 100)
	v69 := mk("eth69", 900)
	v69.ethVer.Store(eth.ETH69)
	served := mk("served", 800)
	served.served.Store(time.Now().UnixNano())

	snapOrder := n.candidates(true)
	if snapOrder[0] != served || snapOrder[1] != v69 || snapOrder[2] != fast {
		t.Errorf("state order %s %s %s, want served eth69 fast", snapOrder[0].id, snapOrder[1].id, snapOrder[2].id)
	}
	if ethOrder := n.candidates(false); ethOrder[0] != fast {
		t.Errorf("eth order starts with %s, want fast", ethOrder[0].id)
	}
}
