package p2pnet

import (
	"os"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/p2p/enode"
)

// Peers that answered a state request are remembered across restarts and
// dialled as static peers on start: nodes that serve state are scarce, and
// finding one again through discovery can take minutes.
const maxGoodPeers = 16

type goodPeers struct {
	mu   sync.Mutex
	file string        // "" = in memory only
	list []*enode.Node // most recently added first
}

func loadGoodPeers(file string) *goodPeers {
	g := &goodPeers{file: file}
	if file == "" {
		return g
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return g
	}
	for _, line := range strings.Split(string(data), "\n") {
		if nd, err := enode.ParseV4(strings.TrimSpace(line)); err == nil && len(g.list) < maxGoodPeers {
			g.list = append(g.list, nd)
		}
	}
	return g
}

func (g *goodPeers) nodes() []*enode.Node {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]*enode.Node(nil), g.list...)
}

// add records a peer that served state and reports whether it was new.
// A known node ID is updated in place if its address changed.
func (g *goodPeers) add(nd *enode.Node) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, old := range g.list {
		if old.ID() == nd.ID() {
			if old.URLv4() != nd.URLv4() {
				g.list[i] = nd
				g.saveLocked()
			}
			return false
		}
	}
	g.list = append([]*enode.Node{nd}, g.list...)
	if len(g.list) > maxGoodPeers {
		g.list = g.list[:maxGoodPeers]
	}
	g.saveLocked()
	return true
}

func (g *goodPeers) saveLocked() {
	if g.file == "" {
		return
	}
	var b strings.Builder
	for _, nd := range g.list {
		b.WriteString(nd.URLv4())
		b.WriteByte('\n')
	}
	tmp := g.file + ".tmp"
	if os.WriteFile(tmp, []byte(b.String()), 0o644) == nil {
		os.Rename(tmp, g.file)
	}
}
