package rpctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Timestamps are nanoseconds since this process-local monotonic epoch.
var epoch = time.Now()

func now() int64 { return time.Since(epoch).Nanoseconds() }

type contextKey struct{}

type Span struct {
	Kind  string `json:"kind"`
	Start int64  `json:"start_ns"`
	End   int64  `json:"end_ns"`
	Round int    `json:"round,omitempty"`
}

type Round struct {
	InlineFetches int `json:"inline_fetches"`
	InlineSuccess int `json:"inline_success"`
}

type Cache struct {
	Reads int `json:"reads"`
	Hits  int `json:"hits"`
}

type Peer struct {
	Kind     string `json:"kind"`
	PeerHash string `json:"peer_sha256"`
	Start    int64  `json:"start_ns"`
	End      int64  `json:"end_ns"`
	Sent     uint32 `json:"sent_bytes"`
	Received uint32 `json:"received_bytes"`
	Hedge    bool   `json:"hedge"`
	Outcome  string `json:"outcome"`
}

type Call struct {
	mu     sync.Mutex
	start  int64
	end    int64
	spans  []Span
	rounds []Round
	cache  map[string]Cache
	peers  []*Peer
}

func From(ctx context.Context) *Call {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(contextKey{}).(*Call)
	return c
}

func (c *Call) Start() int64 {
	if c == nil {
		return 0
	}
	return now()
}

func (c *Call) End(start int64, kind string, round int) {
	if c == nil {
		return
	}
	end := now()
	c.mu.Lock()
	c.spans = append(c.spans, Span{Kind: kind, Start: start, End: end, Round: round})
	c.mu.Unlock()
}

func (c *Call) NewRound() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rounds = append(c.rounds, Round{})
	return len(c.rounds)
}

func (c *Call) Inline(round int, ok bool) {
	if c == nil || round == 0 {
		return
	}
	c.mu.Lock()
	r := &c.rounds[round-1]
	r.InlineFetches++
	if ok {
		r.InlineSuccess++
	}
	c.mu.Unlock()
}

func (c *Call) Read(kind string, hit bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = make(map[string]Cache)
	}
	entry := c.cache[kind]
	entry.Reads++
	if hit {
		entry.Hits++
	}
	c.cache[kind] = entry
	c.mu.Unlock()
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// PeerStart registers the attempt before the peer goroutine can run, so a
// snapshot still includes a hedge that has not exited.
func (c *Call) PeerStart(kind, id string, hedge bool) *Peer {
	if c == nil {
		return nil
	}
	p := &Peer{Kind: kind, PeerHash: digest([]byte(id)), Hedge: hedge, Start: now()}
	c.mu.Lock()
	c.peers = append(c.peers, p)
	c.mu.Unlock()
	return p
}

func (c *Call) PeerSent(p *Peer, bytes uint32) {
	c.mu.Lock()
	p.Sent = bytes
	c.mu.Unlock()
}

func (c *Call) PeerReceived(p *Peer, bytes uint32) {
	c.mu.Lock()
	p.Received = bytes
	c.mu.Unlock()
}

func (c *Call) PeerEnd(p *Peer, outcome string) {
	if c == nil {
		return
	}
	end := now()
	c.mu.Lock()
	p.End, p.Outcome = end, outcome
	c.mu.Unlock()
}
