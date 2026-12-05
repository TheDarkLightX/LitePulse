package p2pnet_test

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params"

	"github.com/pulsechainlite/pulselite/internal/p2pnet"
)

// Columns and states of Linux's /proc/net/tcp and /proc/net/udp tables
// (Documentation/networking/proc_net_tcp.rst). TCP_LISTEN is 10 in
// include/net/tcp_states.h, printed in hex.
const (
	procNetStateField = 3
	procNetInodeField = 9
	tcpListenState    = "0A"
)

// In fixed-peer mode the node opens no listening TCP socket and no UDP socket,
// so peers can't connect to it or reach discovery; it only dials the listed
// peers. The default mode is the control: there the same probe finds both.
func TestFixedPeerModeOpensNoListeningSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads this process's sockets from /proc")
	}
	genesis := core.DefaultPulseChainGenesisBlock().ToBlock()
	opened := func(cfg p2pnet.Config) (added []string) {
		before := ownSockets(t)
		cfg.DataDir, cfg.MaxPeers, cfg.NetworkID = t.TempDir(), 10, networkID
		cfg.Chain, cfg.Genesis, cfg.Name = params.PulseChainConfig, genesis, "pulselite-test"
		cfg.Head = func() *types.Header { return nil }
		node, err := p2pnet.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := node.Start(); err != nil {
			t.Fatal(err)
		}
		defer node.Stop()
		for _, s := range ownSockets(t) {
			if !slices.Contains(before, s) {
				added = append(added, s)
			}
		}
		return added
	}

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t) // nothing listens there, so the dial is refused
	listed := enode.NewV4(&key.PublicKey, net.IPv4(127, 0, 0, 1), port, port)
	peers := filepath.Join(t.TempDir(), "peers.txt")
	if err := os.WriteFile(peers, []byte(listed.URLv4()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if added := opened(p2pnet.Config{FixedPeers: peers}); len(added) != 0 {
		t.Fatalf("fixed-peer mode opened %v", added)
	}

	added := opened(p2pnet.Config{ListenPort: freePort(t)})
	tcp := slices.ContainsFunc(added, func(s string) bool { return strings.HasPrefix(s, "tcp:") })
	udp := slices.ContainsFunc(added, func(s string) bool { return strings.HasPrefix(s, "udp:") })
	if !tcp || !udp {
		t.Fatalf("default mode opened %v, want a listening TCP socket and a UDP socket", added)
	}
	t.Logf("default mode opened %v; fixed-peer mode opened none", added)
}

// ownSockets lists this process's listening TCP sockets and its UDP sockets,
// as "tcp:INODE" and "udp:INODE".
func ownSockets(t *testing.T) []string {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	own := make(map[string]bool)
	for _, fd := range fds {
		link, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if inode, ok := strings.CutPrefix(link, "socket:["); err == nil && ok {
			own[strings.TrimSuffix(inode, "]")] = true
		}
	}
	var out []string
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/self/net/" + table)
		if os.IsNotExist(err) {
			continue // a kernel without IPv6
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n")[1:] { // after the header
			f := strings.Fields(line)
			if len(f) <= procNetInodeField || !own[f[procNetInodeField]] {
				continue
			}
			if strings.HasPrefix(table, "tcp") && f[procNetStateField] != tcpListenState {
				continue
			}
			out = append(out, table[:3]+":"+f[procNetInodeField])
		}
	}
	return out
}
