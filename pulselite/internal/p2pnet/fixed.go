package p2pnet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/event"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

const (
	// Match the vendored p2p/dial.go:43 interval (p2p/server.go:53 + 5s),
	// starting it at close or failure for fixed peers.
	fixedPeerCooldown = 35 * time.Second
	// Match the vendored default TCP dial timeout in p2p/server.go:46.
	fixedDialTimeout = 15 * time.Second
)

func loadFixedPeers(path string, limit int) ([]*enode.Node, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var peers []*enode.Node
	ids := make(map[enode.ID]bool)
	endpoints := make(map[netip.AddrPort]bool)
	scan := bufio.NewScanner(f)
	for line := 1; scan.Scan(); line++ {
		raw := strings.TrimSpace(scan.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		node, endpoint, err := parseFixedPeer(raw)
		if err != nil {
			return nil, fmt.Errorf("fixed peers line %d: %w", line, err)
		}
		if ids[node.ID()] || endpoints[endpoint] {
			return nil, fmt.Errorf("fixed peers line %d: duplicate node identity or TCP endpoint", line)
		}
		if len(peers) >= limit {
			return nil, fmt.Errorf("fixed peer list exceeds p2p.maxpeers (%d)", limit)
		}
		ids[node.ID()], endpoints[endpoint] = true, true
		peers = append(peers, node)
	}
	if err := scan.Err(); err != nil {
		return nil, fmt.Errorf("read fixed peers: %w", err)
	}
	if len(peers) == 0 {
		return nil, errors.New("fixed peer list is empty")
	}
	return peers, nil
}

func parseFixedPeer(raw string) (*enode.Node, netip.AddrPort, error) {
	invalid := errors.New("expected a complete numeric enode with a nonzero TCP port")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "enode" || u.User == nil || u.Path != "" || u.Fragment != "" || u.ForceQuery {
		return nil, netip.AddrPort{}, invalid
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query) > 1 || (len(query) == 1 && (len(query["discport"]) != 1 || query.Get("discport") == "")) {
		return nil, netip.AddrPort{}, invalid
	}
	endpoint, err := netip.ParseAddrPort(u.Host)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" || endpoint.Addr().IsUnspecified() || endpoint.Addr().IsMulticast() {
		return nil, netip.AddrPort{}, invalid
	}
	node, err := enode.ParseV4(raw)
	if err != nil || node.Hostname() != "" {
		return nil, netip.AddrPort{}, invalid
	}
	parsed, ok := node.TCPEndpoint()
	if !ok || canonicalEndpoint(parsed) != canonicalEndpoint(endpoint) {
		return nil, netip.AddrPort{}, invalid
	}
	return node, canonicalEndpoint(endpoint), nil
}

func canonicalEndpoint(endpoint netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
}

type fixedPeer struct {
	endpoint netip.AddrPort
	active   bool
	retryAt  time.Time
}

type fixedDialer struct {
	peers map[enode.ID]*fixedPeer
	mu    sync.Mutex
	tcp   net.Dialer
	ban   func(enode.ID) bool
}

func newFixedDialer(peers []*enode.Node, ban func(enode.ID) bool) *fixedDialer {
	d := &fixedDialer{
		peers: make(map[enode.ID]*fixedPeer, len(peers)),
		tcp:   net.Dialer{Timeout: fixedDialTimeout},
		ban:   ban,
	}
	for _, node := range peers {
		endpoint, _ := node.TCPEndpoint()
		d.peers[node.ID()] = &fixedPeer{endpoint: canonicalEndpoint(endpoint)}
	}
	return d
}

func (d *fixedDialer) reserve(peer *fixedPeer, at time.Time) (time.Duration, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if peer.active {
		return 0, errors.New("fixed peer already active")
	}
	if wait := peer.retryAt.Sub(at); wait > 0 {
		return wait, nil
	}
	peer.active = true
	return 0, nil
}

func (d *fixedDialer) release(peer *fixedPeer, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	peer.active = false
	peer.retryAt = at.Add(fixedPeerCooldown)
}

func (d *fixedDialer) Dial(ctx context.Context, node *enode.Node) (net.Conn, error) {
	id := node.ID()
	peer, ok := d.peers[id]
	endpoint, hasEndpoint := node.TCPEndpoint()
	if !ok || !hasEndpoint || node.Hostname() != "" || canonicalEndpoint(endpoint) != peer.endpoint {
		return nil, errors.New("dial target outside fixed peer list")
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if d.ban(id) {
			return nil, errors.New("fixed peer is temporarily banned")
		}
		wait, err := d.reserve(peer, time.Now())
		if err != nil {
			return nil, err
		}
		if wait == 0 {
			break
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
	start := time.Now()
	conn, err := d.tcp.DialContext(ctx, "tcp", peer.endpoint.String())
	if err != nil {
		at := time.Now()
		d.release(peer, at)
		log.Info("Fixed peer dial failed", "peer_id", id, "dial_started_unix_ms", start.UnixMilli(), "unix_ms", at.UnixMilli(), "reason", err)
		return nil, err
	}
	log.Info("Fixed peer TCP connected", "peer_id", id, "dial_started_unix_ms", start.UnixMilli(), "unix_ms", time.Now().UnixMilli())
	return &fixedConn{
		Conn: conn,
		closed: func(at time.Time) {
			d.release(peer, at)
			log.Info("Fixed peer TCP closed", "peer_id", id, "dial_started_unix_ms", start.UnixMilli(), "unix_ms", at.UnixMilli())
		},
	}, nil
}

type fixedConn struct {
	net.Conn
	closed func(time.Time)
	once   sync.Once
	err    error
}

func (c *fixedConn) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		// The peer scheduler may redial before its Drop event is delivered.
		c.closed(time.Now())
	})
	return c.err
}

type fixedEvents struct {
	stop chan struct{}
	done chan struct{}
}

func watchFixedPeers(srv *p2p.Server) *fixedEvents {
	events := make(chan *p2p.PeerEvent)
	sub := srv.SubscribeEvents(events)
	watch := &fixedEvents{stop: make(chan struct{}), done: make(chan struct{})}
	go watch.run(events, sub)
	return watch
}

func (w *fixedEvents) run(events <-chan *p2p.PeerEvent, sub event.Subscription) {
	defer close(w.done)
	defer sub.Unsubscribe()
	active := make(map[enode.ID]bool)
	stop := w.stop
	for stop != nil || len(active) > 0 {
		select {
		case <-stop:
			stop = nil
		case e := <-events:
			at := time.Now().UnixMilli()
			switch e.Type {
			case p2p.PeerEventTypeAdd:
				active[e.Peer] = true
				log.Info("Fixed peer session open", "peer_id", e.Peer, "unix_ms", at)
			case p2p.PeerEventTypeDrop:
				delete(active, e.Peer)
				log.Info("Fixed peer session end", "peer_id", e.Peer, "unix_ms", at, "reason", e.Error)
			}
		}
	}
}

func (w *fixedEvents) close() {
	close(w.stop)
	<-w.done
}
