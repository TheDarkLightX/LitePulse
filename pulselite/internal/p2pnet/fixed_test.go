package p2pnet

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/p2p/enode"
)

func TestFixedPeerListRequiresNumericUniqueEndpoints(t *testing.T) {
	a := testEnode(t, 30303)
	b := testEnode(t, 30304)
	moved := enode.NewV4(a.Pubkey(), b.IP(), b.TCP(), b.UDP())
	duplicateEndpoint := testEnode(t, a.TCP())
	path := filepath.Join(t.TempDir(), "peers")
	for _, test := range []struct {
		name string
		text string
		want int
	}{
		{"valid", "# fixed\n" + a.URLv4() + "\n\n" + b.URLv4() + "\n", 2},
		{"duplicate identity", a.URLv4() + "\n" + moved.URLv4(), 0},
		{"duplicate endpoint", a.URLv4() + "\n" + duplicateEndpoint.URLv4(), 0},
		{"hostname", strings.Replace(a.URLv4(), a.IP().String(), "example.invalid", 1), 0},
		{"empty", "# no targets\n", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(test.text), 0o600); err != nil {
				t.Fatal(err)
			}
			peers, err := loadFixedPeers(path, 2)
			if len(peers) != test.want || (err == nil) != (test.want != 0) {
				t.Fatalf("got %d peers, err = %v", len(peers), err)
			}
		})
	}
}

func TestFixedPeerDialCooldownAndAllowlist(t *testing.T) {
	node := testEnode(t, 30303)
	d := newFixedDialer([]*enode.Node{node}, func(enode.ID) bool { return false })
	peer := d.peers[node.ID()]
	start := time.Unix(100, 0)
	if wait, err := d.reserve(peer, start); wait != 0 || err != nil {
		t.Fatalf("first reservation = %v, %v", wait, err)
	}
	if _, err := d.reserve(peer, start); err == nil {
		t.Fatal("allowed a duplicate active connection")
	}
	closedAt := start.Add(time.Minute)
	d.release(peer, closedAt)
	retryAt := closedAt.Add(35 * time.Second)
	if wait, err := d.reserve(peer, retryAt.Add(-time.Nanosecond)); wait != time.Nanosecond || err != nil {
		t.Fatalf("reservation before boundary = %v, %v", wait, err)
	}
	if wait, err := d.reserve(peer, retryAt); wait != 0 || err != nil {
		t.Fatalf("reservation at boundary = %v, %v", wait, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	moved := enode.NewV4(node.Pubkey(), node.IP(), node.TCP()+1, node.UDP())
	for _, dest := range []*enode.Node{moved, testEnode(t, node.TCP())} {
		if conn, err := d.Dial(ctx, dest); conn != nil || err == nil || !strings.Contains(err.Error(), "outside fixed peer list") {
			t.Fatalf("unlisted target = %v, %v", conn, err)
		}
	}
}

func TestFixedConnectionRecordsCloseOnce(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	releases := 0
	conn := &fixedConn{Conn: a, closed: func(time.Time) { releases++ }}
	for i := 0; i < 2; i++ {
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if releases != 1 {
		t.Fatalf("recorded %d closes, want 1", releases)
	}
}
