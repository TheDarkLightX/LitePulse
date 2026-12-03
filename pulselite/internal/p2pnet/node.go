// Package p2pnet is a minimal devp2p client for the PulseChain network. It
// speaks eth/69 or eth/68 (headers, bodies, receipts, transaction broadcast) and snap/1
// (account/storage range proofs, bytecodes, trie nodes) to ordinary go-pulse
// peers, so state can be retrieved without any RPC provider.
//
// The node is a well-behaved light participant: it serves block headers from
// its recent window and answers every other request with an empty response
// (the protocol's "data not available"). Nothing received is trusted; callers
// verify all data against consensus-provided roots and hashes.
package p2pnet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/forkid"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/enr"
	"github.com/ethereum/go-ethereum/p2p/nat"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/pulsechainlite/pulselite/internal/metrics"
	"github.com/pulsechainlite/pulselite/internal/rpctrace"
)

// Config configures the node.
type Config struct {
	TraceTraffic bool // count background ETH/SNAP request payloads when RPC tracing is enabled
	DataDir      string
	ListenPort   int
	MaxPeers     int
	Bootnodes    []string
	FixedPeers   string
	NAT          string
	NetworkID    uint64
	Chain        *params.ChainConfig
	Genesis      *types.Block
	Name         string
	// Head returns the current head header (may be nil before sync).
	Head func() *types.Header
	// ServeHeaders answers remote GetBlockHeaders requests from the window.
	ServeHeaders func(req *eth.GetBlockHeadersRequest) []*types.Header
}

// ErrNoPeers is returned when no suitable peer is connected.
var ErrNoPeers = errors.New("no suitable p2p peers connected")

// errEmpty marks a response that carried no data (peer lacks it).
var errEmpty = errors.New("empty response")

// ethENR is the `eth` node record entry go-pulse advertises in discovery
// (go-ethereum's own type is unexported).
type ethENR struct {
	ForkID forkid.ID
	Rest   []rlp.RawValue `rlp:"tail"`
}

func (ethENR) ENRKey() string { return "eth" }

// A peer that was asked for state evictStrikes times while another peer
// answered first, and has not served state for evictIdle (or since it
// connected), is disconnected so its dial slot goes to a new peer. Peers
// without snap (erigon, reth, some go-pulse versions) are kept only up to
// maxEthOnly, for history and transaction broadcast. Dropped peers are not
// redialled or accepted again for evictBan.
//
// Timeouts and empty answers to state requests count as strikes too, so
// peers that never answer are replaced even when no other peer answers
// either. Those are banned only for silentBan: when every peer goes quiet,
// the cause may be this node's own connection.
const (
	evictStrikes = 3
	evictIdle    = 2 * time.Minute
	evictBan     = 30 * time.Minute
	silentBan    = 5 * time.Minute
	maxEthOnly   = 4
)

// errUnexpected marks a response whose message type does not match the
// request it claims to answer.
var errUnexpected = errors.New("unexpected response type")

type peer struct {
	id        string
	p         *p2p.Peer
	connected time.Time
	mu        sync.Mutex
	ethRW     p2p.MsgReadWriter
	snapRW    p2p.MsgReadWriter
	inflite   atomic.Int32
	latency   atomic.Int64 // EWMA, microseconds
	benched   atomic.Int64 // unix nano
	fails     atomic.Int32
	served    atomic.Int64 // unix nano of the last state (snap) response
	strikes   atomic.Int32 // state requests another peer answered first since then
	ethVer    atomic.Uint32
}

// prefersState reports whether state requests should go to this peer before
// others: it speaks eth/69 (the current go-pulse release) or has served
// state before.
func (p *peer) prefersState() bool {
	return p.ethVer.Load() == eth.ETH69 || p.served.Load() > 0
}

func (p *peer) lastServed() time.Time {
	if t := p.served.Load(); t > 0 {
		return time.Unix(0, t)
	}
	return p.connected
}

// penalise slows the peer down in the ordering and benches repeat offenders.
func (p *peer) penalise(latency time.Duration) {
	p.latency.Add(int64(latency / time.Microsecond))
	if f := p.fails.Add(1); f >= 5 {
		p.benched.Store(time.Now().Add(time.Duration(min(f-4, 6)) * 2 * time.Second).UnixNano())
	}
}

func (p *peer) rw(snapProto bool) p2p.MsgReadWriter {
	p.mu.Lock()
	defer p.mu.Unlock()
	if snapProto {
		return p.snapRW
	}
	return p.ethRW
}

// Node is the devp2p client.
type Node struct {
	cfg    Config
	srv    *p2p.Server
	filter forkid.Filter

	mu    sync.RWMutex
	peers map[string]*peer

	dialMix *enode.FairMix
	emu     sync.Mutex
	evicted map[enode.ID]time.Time // ban expiry

	reqID   atomic.Uint64
	pmu     sync.Mutex
	pending map[uint64]*pendingReq

	good               *goodPeers
	fixed              *fixedDialer
	fixedEvents        *fixedEvents
	backgroundSent     atomic.Uint64
	backgroundReceived atomic.Uint64
}

// pendingReq binds a request ID to the peer it was sent to and to the
// response message it expects. ch is nil once the requester has abandoned
// the request, so a late answer from that peer is dropped without penalty.
type pendingReq struct {
	peer       string
	snapProto  bool
	code       uint64
	ch         chan response
	trace      *rpctrace.Call
	observed   *rpctrace.Peer
	background bool
}

type response struct {
	v   any
	err error
}

// New creates the node (not started).
func New(cfg Config) (*Node, error) {
	var fixed []*enode.Node
	if cfg.FixedPeers != "" {
		if len(cfg.Bootnodes) != 0 {
			return nil, errors.New("fixed peers cannot be combined with bootnodes")
		}
		var err error
		fixed, err = loadFixedPeers(cfg.FixedPeers, cfg.MaxPeers)
		if err != nil {
			return nil, err
		}
	}
	key, err := loadNodeKey(filepath.Join(cfg.DataDir, "nodekey"))
	if err != nil {
		return nil, err
	}
	var boot []*enode.Node
	for _, url := range cfg.Bootnodes {
		n, err := enode.Parse(enode.ValidSchemes, url)
		if err != nil {
			return nil, fmt.Errorf("bootnode %q: %w", url, err)
		}
		boot = append(boot, n)
	}
	n := &Node{
		cfg:     cfg,
		filter:  forkid.NewStaticFilter(cfg.Chain, cfg.Genesis),
		peers:   make(map[string]*peer),
		evicted: make(map[enode.ID]time.Time),
		pending: make(map[uint64]*pendingReq),
	}
	server := p2p.Config{
		PrivateKey: key,
		MaxPeers:   cfg.MaxPeers,
		Name:       cfg.Name,
		Protocols: []p2p.Protocol{
			// devp2p runs the highest eth version both sides support.
			{Name: eth.ProtocolName, Version: eth.ETH69, Length: 18, Run: n.ethRunner(eth.ETH69),
				Attributes: []enr.Entry{&ethENR{ForkID: n.status().ForkID}}},
			{Name: eth.ProtocolName, Version: eth.ETH68, Length: 17, Run: n.ethRunner(eth.ETH68)},
			{Name: snap.ProtocolName, Version: snap.SNAP1, Length: 8, Run: n.runSnap},
		},
		Logger: log.Root(),
	}
	if fixed != nil {
		n.fixed = newFixedDialer(fixed, n.isEvicted)
		server.StaticNodes = fixed
		server.MaxPeers = len(fixed)
		server.DialRatio = 1
		server.NoDiscovery = true
		server.Dialer = n.fixed
	} else {
		natm, err := nat.Parse(cfg.NAT)
		if err != nil {
			return nil, err
		}
		n.dialMix = enode.NewFairMix(0)
		n.good = loadGoodPeers(filepath.Join(cfg.DataDir, "good-peers.txt"))
		server.BootstrapNodes = boot
		server.ListenAddr = fmt.Sprintf(":%d", cfg.ListenPort)
		server.NAT = natm
		server.DiscoveryV4 = true
		server.NodeDatabase = filepath.Join(cfg.DataDir, "nodes")
		server.Protocols[0].DialCandidates = n.dialMix
	}
	n.srv = &p2p.Server{Config: server}
	return n, nil
}

func loadNodeKey(path string) (*ecdsa.PrivateKey, error) {
	if key, err := crypto.LoadECDSA(path); err == nil {
		return key, nil
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return key, crypto.SaveECDSA(path, key)
}

// Start starts the p2p server.
func (n *Node) Start() error {
	if n.fixed != nil {
		n.fixedEvents = watchFixedPeers(n.srv)
	}
	if err := n.srv.Start(); err != nil {
		if n.fixedEvents != nil {
			n.fixedEvents.close()
			n.fixedEvents = nil
		}
		return err
	}
	if n.fixed != nil {
		log.Info("Fixed-peer P2P node started", "peers", len(n.srv.StaticNodes))
		go n.reportLoop()
		return nil
	}
	// Dial only nodes whose record advertises a compatible PulseChain fork ID:
	// the discovery DHT is shared with other networks (~90% of the nodes it
	// returns), and checking a record costs a few UDP packets instead of a
	// TCP + RLPx + status handshake. The `snap` record entry is not required:
	// most go-pulse nodes serve snap without advertising it.
	if d := n.srv.DiscoveryV4(); d != nil {
		resolve := func(_ context.Context, nd *enode.Node) *enode.Node {
			if n.isEvicted(nd.ID()) {
				return nil
			}
			nn, err := d.RequestENR(nd)
			if err != nil {
				return nil
			}
			return nn
		}
		it := enode.AsyncFilter(d.RandomNodes(), resolve, 16)
		n.dialMix.AddSource(enode.NewBufferIter(enode.Filter(it, n.dialable), 4))
	}
	// Static peers are dialled right away and redialled whenever they drop.
	good := n.good.nodes()
	for _, nd := range good {
		n.srv.AddPeer(nd)
	}
	log.Info("P2P node started", "enode", n.srv.Self().URLv4(), "maxPeers", n.cfg.MaxPeers, "knownStatePeers", len(good))
	go n.reportLoop()
	return nil
}

func (n *Node) dialable(nd *enode.Node) bool {
	var e ethENR
	return nd.Load(&e) == nil && n.filter(e.ForkID) == nil
}

func (n *Node) isEvicted(id enode.ID) bool {
	n.emu.Lock()
	defer n.emu.Unlock()
	return time.Now().Before(n.evicted[id])
}

// ban bans id for d and reports whether it was not banned already.
func (n *Node) ban(id enode.ID, d time.Duration) bool {
	n.emu.Lock()
	defer n.emu.Unlock()
	already := time.Now().Before(n.evicted[id])
	n.evicted[id] = time.Now().Add(d)
	if !already {
		metrics.P2PEvicted.Inc()
	}
	return !already
}

func hasSnap(p *p2p.Peer) bool { return p.RunningCap(snap.ProtocolName, []uint{snap.SNAP1}) }

func (n *Node) ethOnlyPeers() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	c := 0
	for _, pp := range n.peers {
		if !hasSnap(pp.p) {
			c++
		}
	}
	return c
}

// evict disconnects a peer that does not serve state and bans it for d.
func (n *Node) evict(pp *peer, d time.Duration) {
	if !n.ban(pp.p.ID(), d) {
		return
	}
	log.Debug("Dropping peer that does not serve state", "peer", pp.id[:8], "name", pp.p.Fullname(),
		"connected", time.Since(pp.connected).Round(time.Second))
	pp.p.Disconnect(p2p.DiscUselessPeer)
}

// strikeLosers records a strike against every peer that was asked for state
// before the winner but did not answer first.
func (n *Node) strikeLosers(order []*peer, winner *peer) {
	for _, pp := range order {
		if pp == winner {
			return
		}
		if pp.strikes.Add(1) >= evictStrikes && time.Since(pp.lastServed()) > evictIdle {
			n.evict(pp, evictBan)
		}
	}
}

// strikeSilent records a strike against a peer that timed out or answered a
// state request empty. strikeLosers only runs when some peer answers, so
// without this a node whose snap peers all stopped answering would keep them.
func (n *Node) strikeSilent(pp *peer) {
	if pp.strikes.Add(1) >= evictStrikes && time.Since(pp.lastServed()) > evictIdle {
		n.evict(pp, silentBan)
	}
}

// Stop stops the server.
func (n *Node) Stop() {
	n.srv.Stop()
	if n.fixedEvents != nil {
		n.fixedEvents.close()
		n.fixedEvents = nil
	}
}

// PeerCount returns the number of eth and snap capable peers.
func (n *Node) PeerCount() (ethPeers, snapPeers int) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, p := range n.peers {
		if p.rw(false) != nil {
			ethPeers++
		}
		if p.rw(true) != nil {
			snapPeers++
		}
	}
	return
}

func (n *Node) reportLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		n.srv.LocalNode().Set(&ethENR{ForkID: n.status().ForkID}) // no-op unless a fork passed
		now := time.Now()
		n.emu.Lock()
		for id, until := range n.evicted {
			if now.After(until) {
				delete(n.evicted, id)
			}
		}
		n.emu.Unlock()
		e, s := n.PeerCount()
		metrics.P2PPeers.Set(float64(e))
		metrics.P2PSnapPeers.Set(float64(s))
		log.Info("P2P peers", "eth", e, "snap", s, "total", n.srv.PeerCount())
	}
}

func (n *Node) getPeer(p *p2p.Peer) *peer {
	id := p.ID().String()
	n.mu.Lock()
	defer n.mu.Unlock()
	pp := n.peers[id]
	if pp == nil {
		pp = &peer{id: id, p: p, connected: time.Now()}
		n.peers[id] = pp
	}
	return pp
}

func (n *Node) dropProto(pp *peer, snapProto bool) {
	pp.mu.Lock()
	if snapProto {
		pp.snapRW = nil
	} else {
		pp.ethRW = nil
	}
	empty := pp.snapRW == nil && pp.ethRW == nil
	pp.mu.Unlock()
	if empty {
		n.mu.Lock()
		delete(n.peers, pp.id)
		n.mu.Unlock()
	}
}

func (n *Node) status() *eth.StatusPacket68 {
	head := uint64(30_000_000)
	htime := uint64(time.Now().Unix())
	hash := n.cfg.Genesis.Hash()
	if h := n.cfg.Head(); h != nil {
		head, htime, hash = h.Number.Uint64(), h.Time, h.Hash()
	}
	return &eth.StatusPacket68{
		ProtocolVersion: eth.ETH68,
		NetworkID:       n.cfg.NetworkID,
		TD:              new(big.Int),
		Head:            hash,
		Genesis:         n.cfg.Genesis.Hash(),
		ForkID:          forkid.NewID(n.cfg.Chain, n.cfg.Genesis, head, htime),
	}
}

// status69 is the eth/69 status. No block history is served (body and
// receipt requests are answered empty), so the announced range is the head.
func (n *Node) status69() *eth.StatusPacket69 {
	st := n.status()
	latest := uint64(0)
	if h := n.cfg.Head(); h != nil {
		latest = h.Number.Uint64()
	}
	return &eth.StatusPacket69{
		ProtocolVersion: eth.ETH69,
		NetworkID:       st.NetworkID,
		Genesis:         st.Genesis,
		ForkID:          st.ForkID,
		EarliestBlock:   latest,
		LatestBlock:     latest,
		LatestBlockHash: st.Head,
	}
}

func (n *Node) handshake(rw p2p.MsgReadWriter, version uint) error {
	errc := make(chan error, 2)
	go func() {
		var st any = n.status()
		if version == eth.ETH69 {
			st = n.status69()
		}
		errc <- p2p.Send(rw, eth.StatusMsg, st)
	}()
	go func() {
		msg, err := rw.ReadMsg()
		if err != nil {
			errc <- err
			return
		}
		defer msg.Discard()
		if msg.Code != eth.StatusMsg {
			errc <- fmt.Errorf("first message is not status (code %d)", msg.Code)
			return
		}
		var (
			network uint64
			genesis common.Hash
			fork    forkid.ID
		)
		if version == eth.ETH69 {
			var st eth.StatusPacket69
			if err := msg.Decode(&st); err != nil {
				errc <- err
				return
			}
			network, genesis, fork = st.NetworkID, st.Genesis, st.ForkID
		} else {
			var st eth.StatusPacket68
			if err := msg.Decode(&st); err != nil {
				errc <- err
				return
			}
			network, genesis, fork = st.NetworkID, st.Genesis, st.ForkID
		}
		switch {
		case network != n.cfg.NetworkID:
			errc <- fmt.Errorf("network id %d", network)
		case genesis != n.cfg.Genesis.Hash():
			errc <- errors.New("genesis mismatch")
		default:
			errc <- n.filter(fork)
		}
	}()
	timeout := time.After(5 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err != nil {
				return err
			}
		case <-timeout:
			return errors.New("handshake timeout")
		}
	}
	return nil
}

// ethRunner returns the protocol Run function for one eth version.
func (n *Node) ethRunner(version uint) func(*p2p.Peer, p2p.MsgReadWriter) error {
	return func(p *p2p.Peer, rw p2p.MsgReadWriter) error { return n.runEth(p, rw, version) }
}

func (n *Node) runEth(p *p2p.Peer, rw p2p.MsgReadWriter, version uint) error {
	if n.isEvicted(p.ID()) {
		return p2p.DiscUselessPeer
	}
	if err := n.handshake(rw, version); err != nil {
		log.Trace("eth handshake failed", "peer", p.ID(), "err", err)
		return err
	}
	if !hasSnap(p) && n.ethOnlyPeers() >= maxEthOnly {
		n.ban(p.ID(), evictBan)
		log.Debug("Dropping peer without snap", "peer", p.ID(), "name", p.Fullname())
		return p2p.DiscUselessPeer
	}
	pp := n.getPeer(p)
	pp.ethVer.Store(uint32(version))
	pp.mu.Lock()
	pp.ethRW = rw
	pp.mu.Unlock()
	defer n.dropProto(pp, false)
	log.Debug("eth peer connected", "peer", p.ID(), "name", p.Fullname(), "version", version)
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if err := n.handleEth(pp, rw, msg, version); err != nil {
			msg.Discard()
			return err
		}
		msg.Discard()
	}
}

func (n *Node) handleEth(pp *peer, rw p2p.MsgReadWriter, msg p2p.Msg, version uint) error {
	switch msg.Code {
	case eth.BlockHeadersMsg:
		var res eth.BlockHeadersPacket
		if err := msg.Decode(&res); err != nil {
			return err
		}
		n.deliver(pp, false, msg.Code, res.RequestId, []*types.Header(res.BlockHeadersRequest), msg.Size)
	case eth.BlockBodiesMsg:
		var res eth.BlockBodiesPacket
		if err := msg.Decode(&res); err != nil {
			return err
		}
		n.deliver(pp, false, msg.Code, res.RequestId, []*eth.BlockBody(res.BlockBodiesResponse), msg.Size)
	case eth.ReceiptsMsg:
		if version == eth.ETH69 {
			var res eth.ReceiptsPacket[*eth.ReceiptList69]
			if err := msg.Decode(&res); err != nil {
				return err
			}
			list, err := receipts69(res.List)
			if err != nil {
				return err
			}
			n.deliver(pp, false, msg.Code, res.RequestId, list, msg.Size)
			break
		}
		var res struct {
			RequestId uint64
			List      []types.Receipts
		}
		if err := msg.Decode(&res); err != nil {
			return err
		}
		n.deliver(pp, false, msg.Code, res.RequestId, res.List, msg.Size)
	case eth.GetBlockHeadersMsg:
		var req eth.GetBlockHeadersPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		var headers []*types.Header
		if n.cfg.ServeHeaders != nil && req.GetBlockHeadersRequest != nil {
			headers = n.cfg.ServeHeaders(req.GetBlockHeadersRequest)
		}
		return p2p.Send(rw, eth.BlockHeadersMsg, &eth.BlockHeadersPacket{RequestId: req.RequestId, BlockHeadersRequest: headers})
	case eth.GetBlockBodiesMsg:
		var req eth.GetBlockBodiesPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, eth.BlockBodiesMsg, &eth.BlockBodiesPacket{RequestId: req.RequestId})
	case eth.GetReceiptsMsg:
		var req eth.GetReceiptsPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, eth.ReceiptsMsg, &struct {
			RequestId uint64
			List      []types.Receipts
		}{RequestId: req.RequestId})
	case eth.GetPooledTransactionsMsg:
		var req eth.GetPooledTransactionsPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, eth.PooledTransactionsMsg, &eth.PooledTransactionsPacket{RequestId: req.RequestId})
	case eth.StatusMsg:
		return errors.New("unexpected status message")
	}
	// Announcements, broadcasts and anything else are ignored.
	return nil
}

func (n *Node) runSnap(p *p2p.Peer, rw p2p.MsgReadWriter) error {
	pp := n.getPeer(p)
	pp.mu.Lock()
	pp.snapRW = rw
	pp.mu.Unlock()
	defer n.dropProto(pp, true)
	for {
		msg, err := rw.ReadMsg()
		if err != nil {
			return err
		}
		if err := n.handleSnap(pp, rw, msg); err != nil {
			msg.Discard()
			return err
		}
		msg.Discard()
	}
}

func (n *Node) handleSnap(pp *peer, rw p2p.MsgReadWriter, msg p2p.Msg) error {
	switch msg.Code {
	case snap.AccountRangeMsg:
		res := new(snap.AccountRangePacket)
		if err := msg.Decode(res); err != nil {
			return err
		}
		n.deliver(pp, true, msg.Code, res.ID, res, msg.Size)
	case snap.StorageRangesMsg:
		res := new(snap.StorageRangesPacket)
		if err := msg.Decode(res); err != nil {
			return err
		}
		n.deliver(pp, true, msg.Code, res.ID, res, msg.Size)
	case snap.ByteCodesMsg:
		res := new(snap.ByteCodesPacket)
		if err := msg.Decode(res); err != nil {
			return err
		}
		n.deliver(pp, true, msg.Code, res.ID, res, msg.Size)
	case snap.TrieNodesMsg:
		res := new(snap.TrieNodesPacket)
		if err := msg.Decode(res); err != nil {
			return err
		}
		n.deliver(pp, true, msg.Code, res.ID, res, msg.Size)
	case snap.GetAccountRangeMsg:
		var req snap.GetAccountRangePacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, snap.AccountRangeMsg, &snap.AccountRangePacket{ID: req.ID})
	case snap.GetStorageRangesMsg:
		var req snap.GetStorageRangesPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, snap.StorageRangesMsg, &snap.StorageRangesPacket{ID: req.ID})
	case snap.GetByteCodesMsg:
		var req snap.GetByteCodesPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, snap.ByteCodesMsg, &snap.ByteCodesPacket{ID: req.ID})
	case snap.GetTrieNodesMsg:
		var req snap.GetTrieNodesPacket
		if err := msg.Decode(&req); err != nil {
			return err
		}
		return p2p.Send(rw, snap.TrieNodesMsg, &snap.TrieNodesPacket{ID: req.ID})
	}
	return nil
}

// unsolicitedPenalty is the latency penalty for a response that matches no
// request sent to that peer.
const unsolicitedPenalty = time.Second

// deliver hands a response to the request it answers. The response must come
// from the peer the request was sent to. A response from any other peer, or
// for an ID that is not pending, is dropped and counts against the sender.
// A response of the wrong message type fails the request for that peer.
func (n *Node) deliver(pp *peer, snapProto bool, code, id uint64, v any, size ...uint32) {
	n.pmu.Lock()
	req := n.pending[id]
	if req == nil || req.peer != pp.id {
		n.pmu.Unlock()
		log.Debug("Dropped unsolicited p2p response", "peer", pp.id, "code", code, "id", id)
		metrics.P2PRequests("unsolicited").Inc()
		pp.penalise(unsolicitedPenalty)
		return
	}
	delete(n.pending, id)
	n.pmu.Unlock()
	if len(size) > 0 {
		if req.observed != nil {
			req.trace.PeerReceived(req.observed, size[0])
		}
		if req.background {
			n.backgroundReceived.Add(uint64(size[0]))
		}
	}
	if req.ch == nil {
		return // the requester gave up (hedge lost): not the peer's fault
	}
	if req.snapProto != snapProto || req.code != code {
		req.ch <- response{err: errUnexpected}
		return
	}
	req.ch <- response{v: v}
}

// as converts a response to the type the request expects.
func as[T any](v any) (T, error) {
	r, ok := v.(T)
	if !ok {
		var zero T
		return zero, errUnexpected
	}
	return r, nil
}

// receipts69 converts eth/69 receipt lists, which carry no bloom filters, to
// full receipts through their consensus encoding (EncodeIndex restores the
// transaction type and recomputes the bloom).
func receipts69(lists []*eth.ReceiptList69) ([]types.Receipts, error) {
	out := make([]types.Receipts, len(lists))
	var buf bytes.Buffer
	for i, l := range lists {
		rs := make(types.Receipts, l.Len())
		for j := range rs {
			buf.Reset()
			l.EncodeIndex(j, &buf)
			r := new(types.Receipt)
			if err := r.UnmarshalBinary(buf.Bytes()); err != nil {
				return nil, fmt.Errorf("receipt %d of block %d: %w", j, i, err)
			}
			rs[j] = r
		}
		out[i] = rs
	}
	return out, nil
}

// candidates returns usable peers ordered by load and latency.
func (n *Node) candidates(snapProto bool) []*peer {
	now := time.Now().UnixNano()
	n.mu.RLock()
	var list, benched []*peer
	for _, p := range n.peers {
		if p.rw(snapProto) == nil || p.rw(false) == nil {
			continue
		}
		if p.benched.Load() > now {
			benched = append(benched, p)
			continue
		}
		list = append(list, p)
	}
	n.mu.RUnlock()
	if len(list) == 0 {
		list = benched // better a slow peer than none
	}
	sort.Slice(list, func(i, j int) bool {
		if snapProto {
			if pi, pj := list[i].prefersState(), list[j].prefersState(); pi != pj {
				return pi
			}
		}
		li, lj := list[i].inflite.Load(), list[j].inflite.Load()
		if li != lj {
			return li < lj
		}
		return rankLatency(list[i]) < rankLatency(list[j])
	})
	return list
}

// unknownLatency ranks peers without a latency sample behind proven fast
// peers but ahead of slow ones (some fresh peers never answer snap requests).
const unknownLatency = int64(400 * time.Millisecond / time.Microsecond)

func rankLatency(p *peer) int64 {
	if l := p.latency.Load(); l > 0 {
		return l
	}
	return unknownLatency
}

var errAbandoned = errors.New("abandoned (another peer answered first)")

const (
	snapHedge  = 500 * time.Millisecond
	retryDelay = 750 * time.Millisecond
)

// attempt sends one request to one peer and waits for a checked response.
// want is the message code of the expected response.
func (n *Node) attempt(ctx context.Context, kind string, pp *peer, snapProto bool, want uint64, timeout time.Duration,
	send func(rw p2p.MsgReadWriter, id uint64) error, check func(any) error, observations ...*rpctrace.Peer) (any, error) {
	var observed *rpctrace.Peer
	var trace *rpctrace.Call
	outcome := "panic"
	if len(observations) > 0 {
		observed = observations[0]
	}
	if observed != nil {
		trace = rpctrace.From(ctx)
		defer func() { trace.PeerEnd(observed, outcome) }()
	}
	rw := pp.rw(snapProto)
	if rw == nil {
		outcome = "disconnected"
		return nil, errors.New("peer disconnected")
	}
	id := n.reqID.Add(1)
	req := &pendingReq{peer: pp.id, snapProto: snapProto, code: want, ch: make(chan response, 1),
		trace: trace, observed: observed, background: n.cfg.TraceTraffic && observed == nil}
	if observed != nil || req.background {
		rw = measuringWriter{MsgReadWriter: rw, sent: func(size uint32) {
			if observed != nil {
				trace.PeerSent(observed, size)
			} else {
				n.backgroundSent.Add(uint64(size))
			}
		}}
	}
	n.pmu.Lock()
	n.pending[id] = req
	n.pmu.Unlock()
	pp.inflite.Add(1)
	start := time.Now()
	reason := ""
	err := send(rw, id)
	var res any
	answered := false
	if err != nil {
		reason = "send"
	} else {
		select {
		case r := <-req.ch:
			answered = true
			res, err = r.v, r.err
			if err != nil {
				reason = "unexpected"
			}
		case <-time.After(timeout):
			err, reason = errors.New("request timeout"), "timeout"
		case <-ctx.Done():
			err = errAbandoned
		}
	}
	pp.inflite.Add(-1)
	if !answered {
		n.pmu.Lock()
		if err == errAbandoned && n.pending[id] == req {
			// Keep the ID bound to the peer for a while, so its late answer
			// is dropped quietly instead of counting as unsolicited.
			n.pending[id] = &pendingReq{peer: pp.id, background: req.background}
			time.AfterFunc(timeout, func() {
				n.pmu.Lock()
				if r := n.pending[id]; r != nil && r.ch == nil {
					delete(n.pending, id)
				}
				n.pmu.Unlock()
			})
		} else {
			delete(n.pending, id)
		}
		n.pmu.Unlock()
	}
	if err == errAbandoned {
		outcome = "abandoned"
		return nil, err // not the peer's fault: no metrics, no penalty
	}
	if err == nil {
		start := trace.Start()
		err = check(res)
		trace.End(start, "verify", 0)
		if err != nil {
			reason = "invalid"
			if errors.Is(err, errEmpty) {
				reason = "empty"
			}
		}
	}
	if err == nil {
		d := time.Since(start)
		us := d.Microseconds()
		if old := pp.latency.Load(); old == 0 {
			pp.latency.Store(us)
		} else {
			pp.latency.Store((old*7 + us) / 8)
		}
		pp.fails.Store(0)
		if snapProto {
			if pp.served.Swap(time.Now().UnixNano()) == 0 {
				n.rememberGood(pp)
			}
			pp.strikes.Store(0)
		}
		metrics.P2PRequests("ok").Inc()
		outcome = "ok"
		metrics.P2PKind(kind, "ok").Inc()
		metrics.P2PLatency(kind).Observe(d.Seconds())
		return res, nil
	}
	metrics.P2PRequests("fail").Inc()
	outcome = reason
	metrics.P2PKind(kind, reason).Inc()
	// Penalise slow/empty peers in the ordering and bench repeat offenders.
	pp.penalise(timeout / 4)
	if snapProto && (reason == "timeout" || reason == "empty") {
		n.strikeSilent(pp)
	}
	return nil, fmt.Errorf("peer %s: %w", shortID(pp.id), err)
}

// BackgroundPayload reports request/response RLP payload bytes for node work
// outside traced RPC callbacks.
func (n *Node) BackgroundPayload() (sent, received uint64) {
	return n.backgroundSent.Load(), n.backgroundReceived.Load()
}

type measuringWriter struct {
	p2p.MsgReadWriter
	sent func(uint32)
}

func (w measuringWriter) WriteMsg(msg p2p.Msg) error {
	err := w.MsgReadWriter.WriteMsg(msg)
	if err == nil {
		w.sent(msg.Size)
	}
	return err
}

// rememberGood records a peer that served state so later starts dial it
// first. Inbound peers are skipped: their address carries a temporary port.
func (n *Node) rememberGood(pp *peer) {
	if n.good == nil || pp.p == nil || pp.p.Inbound() {
		return
	}
	nd := pp.p.Node()
	if nd == nil || nd.IP() == nil || nd.TCP() == 0 {
		return
	}
	if n.good.add(nd) {
		log.Info("Remembered peer that serves state", "peer", shortID(pp.id), "name", pp.p.Fullname(), "eth", pp.ethVer.Load())
	}
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// request sends a request to up to attempts distinct peers until a response
// passes check. If a peer has not answered within hedge, the request is
// also sent to the next best peer (hedged request) and the first valid
// answer wins, so a single slow or state-less peer does not stall callers.
func (n *Node) request(parent context.Context, kind string, snapProto bool, want uint64, timeout time.Duration, attempts int,
	send func(rw p2p.MsgReadWriter, id uint64) error, check func(any) error) (any, error) {
	trace := rpctrace.From(parent)
	if trace != nil {
		defer trace.End(trace.Start(), "peer_wait", 0)
	}
	// Losing hedged attempts are cancelled as soon as one attempt succeeds.
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type result struct {
		pp  *peer
		v   any
		err error
	}
	results := make(chan result, attempts)
	tried := map[string]bool{}
	var order []*peer // launch order of the current round
	launched := 0
	launch := func(hedged bool) bool {
		for _, c := range n.candidates(snapProto) {
			if !tried[c.id] {
				tried[c.id] = true
				launched++
				order = append(order, c)
				observed := trace.PeerStart(kind, c.id, hedged)
				go func(pp *peer) {
					// A bug in a response check must fail this peer's
					// attempt, not the whole process.
					defer func() {
						if r := recover(); r != nil {
							log.Error("P2P request panicked", "kind", kind, "peer", shortID(pp.id), "panic", r, "stack", string(debug.Stack()))
							pp.penalise(timeout / 4)
							results <- result{pp, nil, fmt.Errorf("peer %s: request panicked: %v", shortID(pp.id), r)}
						}
					}()
					v, err := n.attempt(ctx, kind, pp, snapProto, want, timeout, send, check, observed)
					results <- result{pp, v, err}
				}(c)
				return true
			}
		}
		return false
	}
	for wait := 0; !launch(false); wait++ {
		if wait >= 3 {
			return nil, ErrNoPeers
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	hedge := timeout / 4
	if snapProto {
		hedge = min(hedge, snapHedge) // small state requests: a healthy peer answers in ~150 ms
	}
	timer := time.NewTimer(hedge)
	defer timer.Stop()
	outstanding := 1
	retried := false
	var lastErr error = ErrNoPeers
	for outstanding > 0 {
		select {
		case r := <-results:
			outstanding--
			if r.err == nil {
				if snapProto {
					n.strikeLosers(order, r.pp)
				}
				return r.v, nil
			}
			lastErr = r.err
			if launched < attempts && launch(false) {
				outstanding++
			} else if outstanding == 0 && !retried {
				// Every candidate failed, typically because peers have not
				// imported the newest block yet: give them a moment.
				retried = true
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				clear(tried)
				order = order[:0]
				launched = 0
				if launch(false) {
					outstanding++
				}
			}
		case <-timer.C:
			if launched < attempts && launch(true) {
				outstanding++
			}
			timer.Reset(hedge)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// AccountRange requests a single-key account range proof.
func (n *Node) AccountRange(ctx context.Context, root, key common.Hash) (*snap.AccountRangePacket, error) {
	res, err := n.request(ctx, "account", true, snap.AccountRangeMsg, 4*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, snap.GetAccountRangeMsg, &snap.GetAccountRangePacket{ID: id, Root: root, Origin: key, Limit: key, Bytes: 1})
	}, func(v any) error {
		r, err := as[*snap.AccountRangePacket](v)
		if err != nil {
			return err
		}
		if len(r.Accounts) == 0 && len(r.Proof) == 0 {
			return errEmpty
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return as[*snap.AccountRangePacket](res)
}

// StorageRange requests a single-slot storage range proof for one account.
func (n *Node) StorageRange(ctx context.Context, root, account, slot common.Hash) (*snap.StorageRangesPacket, error) {
	res, err := n.request(ctx, "storage", true, snap.StorageRangesMsg, 4*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, snap.GetStorageRangesMsg, &snap.GetStorageRangesPacket{
			ID: id, Root: root, Accounts: []common.Hash{account}, Origin: slot.Bytes(), Limit: slot.Bytes(), Bytes: 1,
		})
	}, func(v any) error {
		r, err := as[*snap.StorageRangesPacket](v)
		if err != nil {
			return err
		}
		if len(r.Slots) == 0 && len(r.Proof) == 0 {
			return errEmpty
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return as[*snap.StorageRangesPacket](res)
}

// ByteCodes requests contract code by hash.
func (n *Node) ByteCodes(ctx context.Context, hashes []common.Hash) ([][]byte, error) {
	res, err := n.request(ctx, "codes", true, snap.ByteCodesMsg, 5*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, snap.GetByteCodesMsg, &snap.GetByteCodesPacket{ID: id, Hashes: hashes, Bytes: 4 << 20})
	}, func(v any) error {
		r, err := as[*snap.ByteCodesPacket](v)
		if err != nil {
			return err
		}
		if len(r.Codes) == 0 {
			return errEmpty
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	r, err := as[*snap.ByteCodesPacket](res)
	if err != nil {
		return nil, err
	}
	return r.Codes, nil
}

// TrieNodes requests trie nodes by path.
func (n *Node) TrieNodes(ctx context.Context, root common.Hash, paths []snap.TrieNodePathSet) ([][]byte, error) {
	res, err := n.request(ctx, "trienodes", true, snap.TrieNodesMsg, 5*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, snap.GetTrieNodesMsg, &snap.GetTrieNodesPacket{ID: id, Root: root, Paths: paths, Bytes: 2 << 20})
	}, func(v any) error {
		r, err := as[*snap.TrieNodesPacket](v)
		if err != nil {
			return err
		}
		if len(r.Nodes) == 0 {
			return errEmpty
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	r, err := as[*snap.TrieNodesPacket](res)
	if err != nil {
		return nil, err
	}
	return r.Nodes, nil
}

// Headers requests headers; check validates the (untrusted) result.
func (n *Node) Headers(ctx context.Context, req *eth.GetBlockHeadersRequest, check func([]*types.Header) error) ([]*types.Header, error) {
	res, err := n.request(ctx, "headers", false, eth.BlockHeadersMsg, 8*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, eth.GetBlockHeadersMsg, &eth.GetBlockHeadersPacket{RequestId: id, GetBlockHeadersRequest: req})
	}, func(v any) error {
		hs, err := as[[]*types.Header](v)
		if err != nil {
			return err
		}
		if len(hs) == 0 {
			return errEmpty
		}
		return check(hs)
	})
	if err != nil {
		return nil, err
	}
	return as[[]*types.Header](res)
}

// Bodies requests block bodies; check validates the result.
func (n *Node) Bodies(ctx context.Context, hashes []common.Hash, check func([]*eth.BlockBody) error) ([]*eth.BlockBody, error) {
	res, err := n.request(ctx, "bodies", false, eth.BlockBodiesMsg, 8*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, eth.GetBlockBodiesMsg, &eth.GetBlockBodiesPacket{RequestId: id, GetBlockBodiesRequest: hashes})
	}, func(v any) error {
		bs, err := as[[]*eth.BlockBody](v)
		if err != nil {
			return err
		}
		if len(bs) == 0 {
			return errEmpty
		}
		return check(bs)
	})
	if err != nil {
		return nil, err
	}
	return as[[]*eth.BlockBody](res)
}

// Receipts requests block receipts; check validates the result.
func (n *Node) Receipts(ctx context.Context, hashes []common.Hash, check func([]types.Receipts) error) ([]types.Receipts, error) {
	res, err := n.request(ctx, "receipts", false, eth.ReceiptsMsg, 8*time.Second, 6, func(rw p2p.MsgReadWriter, id uint64) error {
		return p2p.Send(rw, eth.GetReceiptsMsg, &eth.GetReceiptsPacket{RequestId: id, GetReceiptsRequest: hashes})
	}, func(v any) error {
		rs, err := as[[]types.Receipts](v)
		if err != nil {
			return err
		}
		if len(rs) == 0 {
			return errEmpty
		}
		return check(rs)
	})
	if err != nil {
		return nil, err
	}
	return as[[]types.Receipts](res)
}

// BroadcastTx sends a transaction to up to 8 peers. It returns the number of
// peers the transaction was sent to.
func (n *Node) BroadcastTx(tx *types.Transaction) int {
	if n.fixed != nil {
		return 0
	}
	sent := 0
	for _, p := range n.candidates(false) {
		if sent >= 8 {
			break
		}
		if rw := p.rw(false); rw != nil && p2p.Send(rw, eth.TransactionsMsg, types.Transactions{tx}) == nil {
			sent++
		}
	}
	return sent
}
