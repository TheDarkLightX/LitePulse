package p2pnet

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/rlp"
)

// captureRW records the request ID of every message sent through it.
type captureRW struct{ ids chan uint64 }

func (c *captureRW) ReadMsg() (p2p.Msg, error) { return p2p.Msg{}, errors.New("not readable") }

func (c *captureRW) WriteMsg(msg p2p.Msg) error {
	var req struct {
		ID   uint64
		Rest []rlp.RawValue `rlp:"tail"`
	}
	if err := msg.Decode(&req); err != nil {
		return err
	}
	c.ids <- req.ID
	return nil
}

func (c *captureRW) next(t *testing.T) uint64 {
	t.Helper()
	select {
	case id := <-c.ids:
		return id
	case <-time.After(5 * time.Second):
		t.Fatal("no request sent")
		return 0
	}
}

// bindingNode returns a node with one connected peer that requests go to,
// and a second peer that is not a candidate (it plays the attacker).
func bindingNode() (*Node, *peer, *captureRW, *peer) {
	rw := &captureRW{ids: make(chan uint64, 16)}
	honest := &peer{id: "aaaaaaaaaaaaaaaa", ethRW: rw, snapRW: rw}
	other := &peer{id: "bbbbbbbbbbbbbbbb"}
	n := &Node{
		peers:   map[string]*peer{honest.id: honest},
		pending: make(map[uint64]*pendingReq),
	}
	return n, honest, rw, other
}

type accountResult struct {
	res *snap.AccountRangePacket
	err error
}

func startAccountRange(n *Node) (chan accountResult, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	out := make(chan accountResult, 1)
	go func() {
		res, err := n.AccountRange(ctx, [32]byte{1}, [32]byte{2})
		out <- accountResult{res, err}
	}()
	return out, cancel
}

func waitAccount(t *testing.T, out chan accountResult) accountResult {
	t.Helper()
	select {
	case r := <-out:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
		return accountResult{}
	}
}

func TestResponseFromWrongPeerIgnored(t *testing.T) {
	n, honest, rw, other := bindingNode()
	out, cancel := startAccountRange(n)
	defer cancel()
	id := rw.next(t)

	forged := &snap.AccountRangePacket{ID: id, Proof: [][]byte{{0xde, 0xad}}}
	n.deliver(other, true, snap.AccountRangeMsg, id, forged)

	if got := other.fails.Load(); got != 1 {
		t.Fatalf("sender of the forged response: fails = %d, want 1", got)
	}
	n.pmu.Lock()
	req := n.pending[id]
	n.pmu.Unlock()
	if req == nil || req.peer != honest.id {
		t.Fatal("forged response from another peer removed the pending request")
	}

	good := &snap.AccountRangePacket{ID: id, Proof: [][]byte{{0x01}}}
	n.deliver(honest, true, snap.AccountRangeMsg, id, good)
	r := waitAccount(t, out)
	if r.err != nil {
		t.Fatalf("request failed: %v", r.err)
	}
	if r.res != good {
		t.Fatal("request returned the forged response")
	}
	if got := honest.fails.Load(); got != 0 {
		t.Fatalf("honest peer: fails = %d, want 0", got)
	}
}

func TestWrongMessageTypeForPendingID(t *testing.T) {
	n, honest, rw, _ := bindingNode()
	out, cancel := startAccountRange(n)
	defer cancel()
	id := rw.next(t)

	// A header response on the eth protocol for a pending snap request.
	n.deliver(honest, false, eth.BlockHeadersMsg, id, []*types.Header{{}})

	// The attempt fails, so the request retries with a new ID.
	retry := rw.next(t)
	if retry == id {
		t.Fatal("retry reused the request ID")
	}
	if got := honest.fails.Load(); got != 1 {
		t.Fatalf("fails = %d, want 1", got)
	}
	select {
	case r := <-out:
		t.Fatalf("mismatched response finished the request: %+v", r)
	default:
	}

	// The right code with the wrong payload type reaches the comma-ok check.
	n.deliver(honest, true, snap.AccountRangeMsg, retry, []*types.Header{{}})
	r := waitAccount(t, out)
	if r.err == nil || !errors.Is(r.err, errUnexpected) {
		t.Fatalf("err = %v, want errUnexpected", r.err)
	}
	if r.res != nil {
		t.Fatal("mismatched response fulfilled the request")
	}
}

func TestRightPeerAndTypeDelivered(t *testing.T) {
	n, honest, rw, _ := bindingNode()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type result struct {
		hs  []*types.Header
		err error
	}
	out := make(chan result, 1)
	go func() {
		hs, err := n.Headers(ctx, &eth.GetBlockHeadersRequest{Amount: 1}, func([]*types.Header) error { return nil })
		out <- result{hs, err}
	}()
	id := rw.next(t)
	want := []*types.Header{{Extra: []byte("x")}}
	n.deliver(honest, false, eth.BlockHeadersMsg, id, want)
	select {
	case r := <-out:
		if r.err != nil {
			t.Fatalf("request failed: %v", r.err)
		}
		if len(r.hs) != 1 || r.hs[0] != want[0] {
			t.Fatal("request returned the wrong headers")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
	}
}

func TestUnsolicitedResponseCounted(t *testing.T) {
	n, honest, _, _ := bindingNode()
	n.deliver(honest, true, snap.AccountRangeMsg, 12345, &snap.AccountRangePacket{ID: 12345})
	if got := honest.fails.Load(); got != 1 {
		t.Fatalf("fails = %d, want 1", got)
	}
}

func TestLateAnswerToAbandonedRequestNotCounted(t *testing.T) {
	n, honest, rw, _ := bindingNode()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := n.attempt(ctx, "account", honest, true, snap.AccountRangeMsg, 4*time.Second,
			func(rw p2p.MsgReadWriter, id uint64) error {
				return p2p.Send(rw, snap.GetAccountRangeMsg, &snap.GetAccountRangePacket{ID: id})
			}, func(any) error { return nil })
		errc <- err
	}()
	id := rw.next(t)
	cancel()
	if err := <-errc; err != errAbandoned {
		t.Fatalf("err = %v, want errAbandoned", err)
	}
	n.deliver(honest, true, snap.AccountRangeMsg, id, &snap.AccountRangePacket{ID: id})
	if got := honest.fails.Load(); got != 0 {
		t.Fatalf("fails = %d, want 0", got)
	}
}

func TestPanickingCheckRecovered(t *testing.T) {
	n, honest, rw, _ := bindingNode()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := n.request(ctx, "account", true, snap.AccountRangeMsg, 4*time.Second, 1,
			func(rw p2p.MsgReadWriter, id uint64) error {
				return p2p.Send(rw, snap.GetAccountRangeMsg, &snap.GetAccountRangePacket{ID: id})
			}, func(any) error { panic("check bug") })
		errc <- err
	}()
	for i := 0; i < 2; i++ { // the first attempt and the one retry
		id := rw.next(t)
		n.deliver(honest, true, snap.AccountRangeMsg, id, &snap.AccountRangePacket{ID: id})
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("panicking check reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish after a panic")
	}
}
