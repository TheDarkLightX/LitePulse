package p2pnet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/pulsechainlite/pulselite/internal/rpctrace"
)

func TestR0PeerTracePayload(t *testing.T) {
	n, honest, wire, _ := bindingNode()
	var trace bytes.Buffer
	handler := rpctrace.NewSink(&trace).Wrap("public", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Consume through the wrapper, as the real RPC decoder does.
		var message json.RawMessage
		if err := json.NewDecoder(req.Body).Decode(&message); err != nil {
			t.Error(err)
			return
		}
		ctx, call := rpctrace.Enter(req.Context(), "eth_getBalance")
		defer call.Leave()
		if _, err := n.AccountRange(ctx, [32]byte{1}, [32]byte{2}); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"jsonrpc":"2.0","id":"peer-test","method":"eth_getBalance","params":[]}`))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}()
	id := wire.next(t)
	packet := &snap.AccountRangePacket{ID: id, Proof: [][]byte{{0x01}}}
	received, err := rlp.EncodeToBytes(packet)
	if err != nil {
		t.Fatal(err)
	}
	request, err := rlp.EncodeToBytes(&snap.GetAccountRangePacket{ID: id, Root: [32]byte{1}, Origin: [32]byte{2}, Limit: [32]byte{2}, Bytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	n.deliver(honest, true, snap.AccountRangeMsg, id, packet, uint32(len(received)))
	<-done

	var row struct {
		Peers []rpctrace.Peer
		Spans []rpctrace.Span
	}
	if err := json.Unmarshal(trace.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if len(row.Peers) != 1 {
		t.Fatalf("expected one peer attempt: %s", trace.Bytes())
	}
	p := row.Peers[0]
	peerHash := sha256.Sum256([]byte(honest.id))
	if p.Kind != "account" || p.PeerHash != hex.EncodeToString(peerHash[:]) || p.Outcome != "ok" ||
		int(p.Sent) != len(request) || int(p.Received) != len(received) || p.Hedge || p.End <= p.Start {
		t.Fatalf("unexpected attempt: %+v", p)
	}
	if len(row.Spans) != 2 || row.Spans[0].Kind != "verify" || row.Spans[1].Kind != "peer_wait" {
		t.Fatalf("unexpected spans: %+v", row.Spans)
	}
}
