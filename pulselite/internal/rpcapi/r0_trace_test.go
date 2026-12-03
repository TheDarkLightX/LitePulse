package rpcapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/pulsechainlite/pulselite/internal/chain"
	"github.com/pulsechainlite/pulselite/internal/exec"
	"github.com/pulsechainlite/pulselite/internal/proof"
	"github.com/pulsechainlite/pulselite/internal/rpctrace"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

type traceCase struct {
	name   string
	method string
	params []any
}

func (c traceCase) request(id string) []byte {
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": c.method, "params": c.params})
	if err != nil {
		panic(err)
	}
	return data
}

func fixtureRPC(t *testing.T, cfg *params.ChainConfig, headerChain *chain.Chain, backend verified.Backend, coFetchCode bool) *rpc.Server {
	t.Helper()
	s := verified.NewSource(memorydb.New(), backend, headerChain)
	s.CoFetchCode = coFetchCode
	// Use upstream rpcapi suite limits so the existing fixture calls are admissible.
	e := exec.New(cfg, s, headerChain, 40)
	srv := rpc.NewServer()
	api := NewEthAPI(&Backend{Chain: headerChain, Exec: e, GasCap: 50_000_000, StateWindow: 120})
	if err := srv.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return srv
}

func invokeRPC(handler http.Handler, data []byte) (int, []byte, int64) {
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	start := time.Now()
	handler.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes(), time.Since(start).Nanoseconds()
}

func assertRPCParity(t *testing.T, name string, offStatus, onStatus int, off, on []byte) {
	t.Helper()
	var a, b any
	if offStatus != onStatus || json.Unmarshal(off, &a) != nil || json.Unmarshal(on, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("%s: off %d %s, on %d %s", name, offStatus, off, onStatus, on)
	}
}

func TestR0TraceRecordedMainnet(t *testing.T) {
	var p struct {
		Header  *types.Header `json:"header"`
		Entries []struct {
			Address common.Address       `json:"address"`
			Slots   []common.Hash        `json:"slots"`
			Result  *proof.AccountResult `json:"result"`
		} `json:"entries"`
	}
	data, err := os.ReadFile("../../testdata/mainnet_proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	ch, err := chain.Open("", params.PulseChainConfig, chain.Windows{})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	h := p.Header
	ch.AddHeader(h)
	if _, err := ch.SetHead(h.Hash()); err != nil {
		t.Fatal(err)
	}
	f := verified.NewFixture()
	var cases []traceCase
	for i, item := range p.Entries {
		f.Accounts[fmt.Sprintf("%d:%s", h.Number.Uint64(), item.Address.Hex())] = item.Result
		for j, slot := range item.Slots {
			f.Slots[fmt.Sprintf("%d:%s:%s", h.Number.Uint64(), item.Address.Hex(), slot.Hex())] = item.Result.StorageProof[j]
			cases = append(cases, traceCase{fmt.Sprintf("mainnet-slot-%d-%d", i, j), "eth_getStorageAt", []any{item.Address, slot, "latest"}})
		}
		cases = append(cases, traceCase{fmt.Sprintf("mainnet-balance-%d", i), "eth_getBalance", []any{item.Address, "latest"}})
		cases = append(cases, traceCase{fmt.Sprintf("mainnet-nonce-%d", i), "eth_getTransactionCount", []any{item.Address, "latest"}})
	}
	// The committed proof-only capture has no code blobs. Both arms use the
	// same supported read path without speculative code prefetch.
	off := fixtureRPC(t, params.PulseChainConfig, ch, &verified.Replay{F: f}, false)
	on := fixtureRPC(t, params.PulseChainConfig, ch, &verified.Replay{F: f}, false)
	var trace bytes.Buffer
	handler := rpctrace.NewSink(&trace).Wrap("public", on)
	for _, c := range cases {
		body := c.request(c.name)
		as, a, _ := invokeRPC(off, body)
		bs, b, _ := invokeRPC(handler, body)
		assertRPCParity(t, c.name, as, bs, a, b)
		var reply struct{ Result json.RawMessage }
		if err := json.Unmarshal(a, &reply); err != nil || len(reply.Result) == 0 {
			t.Fatalf("%s did not return a result: %s", c.name, a)
		}
	}
	if got := bytes.Count(trace.Bytes(), []byte{'\n'}); got != len(cases) {
		t.Fatalf("traced %d of %d requests", got, len(cases))
	}
	t.Logf("%d recorded-mainnet state queries answered equally", len(cases))
}

func TestR0TraceFixtureAccounting(t *testing.T) {
	// Two generated blocks exercise a parent-linked head plus available body/receipts.
	tc := testutil.NewChain(2)
	ch, err := chain.Open("", tc.Config, chain.Windows{Headers: 8192, Logs: 1024, Reorg: 128})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	ch.AddHeader(tc.Genesis.Header())
	for i, b := range tc.Blocks {
		ch.AddBlock(b)
		ch.SetReceipts(b.Hash(), tc.Receipts[i])
	}
	head := tc.Blocks[len(tc.Blocks)-1]
	if _, err := ch.SetHead(head.Hash()); err != nil {
		t.Fatal(err)
	}
	slot := common.BigToHash(big.NewInt(1))
	call := map[string]any{"from": tc.Sender, "to": tc.Store, "data": slot}
	cases := []traceCase{
		{"balance", "eth_getBalance", []any{tc.Sender, "0x2"}},
		{"nonce", "eth_getTransactionCount", []any{tc.Sender, "0x2"}},
		{"code", "eth_getCode", []any{tc.Store, "0x2"}},
		{"slot", "eth_getStorageAt", []any{tc.Store, slot, "0x2"}},
		{"read-call", "eth_call", []any{call, "0x2"}},
		{"estimate", "eth_estimateGas", []any{call, "0x2"}},
		{"fees", "eth_feeHistory", []any{"0x1", "0x2", []int{50}}},
		{"block", "eth_getBlockByNumber", []any{"0x2", true}},
		{"receipt", "eth_getTransactionReceipt", []any{head.Transactions()[0].Hash()}},
		{"logs", "eth_getLogs", []any{map[string]any{"blockHash": head.Hash()}}},
	}
	record := verified.NewRecorder(&testutil.Backend{C: tc})
	capture := fixtureRPC(t, tc.Config, ch, record, true)
	for _, c := range cases {
		_, reply, _ := invokeRPC(capture, c.request("capture/"+c.name))
		var response struct{ Result json.RawMessage }
		if json.Unmarshal(reply, &response) != nil || len(response.Result) == 0 {
			t.Fatalf("record %s: %s", c.name, reply)
		}
	}

	dir := os.Getenv("R0_FIXTURE_RAW")
	if dir == "" {
		dir = t.TempDir()
	}
	out, err := os.Create(filepath.Join(dir, "fixture-trace.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	raw, err := os.Create(filepath.Join(dir, "fixture-pairs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	off := fixtureRPC(t, tc.Config, ch, &verified.Replay{F: record.F}, true)
	on := fixtureRPC(t, tc.Config, ch, &verified.Replay{F: record.F}, true)
	var innerOn int64
	clocked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		on.ServeHTTP(w, r)
		innerOn = time.Since(start).Nanoseconds()
	})
	plain := node.NewHTTPHandlerStack(off, nil, []string{"*"}, nil)
	traced := node.NewHTTPHandlerStack(rpctrace.NewSink(out).Wrap("public", clocked), nil, []string{"*"}, nil)
	enc := json.NewEncoder(raw)
	// Forty matched warm draws per method expose p90 while keeping the offline
	// check short. The first cold draw per method also primes identical caches.
	const warmDraws = 40
	for repeat := 0; repeat <= warmDraws; repeat++ {
		phase := "warm"
		if repeat == 0 {
			phase = "cold"
		}
		for i, c := range cases {
			id := fmt.Sprintf("fixture/%d/%s", repeat, c.name)
			body := c.request(id)
			var as, bs int
			var a, b []byte
			var oa, ob int64
			onFirst := (i+repeat)%2 != 0
			if onFirst {
				bs, b, ob = invokeRPC(traced, body)
				as, a, oa = invokeRPC(plain, body)
			} else {
				as, a, oa = invokeRPC(plain, body)
				bs, b, ob = invokeRPC(traced, body)
			}
			assertRPCParity(t, c.name, as, bs, a, b)
			if err := enc.Encode(map[string]any{
				"rpc_id": id, "method": c.method, "scenario": c.name, "phase": phase,
				"off_ns": oa, "on_ns": ob, "inner_on_ns": innerOn, "on_first": onFirst,
				"status": as, "answer": json.RawMessage(a),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	body := []byte(fmt.Sprintf("[%s,%s,%s]",
		cases[0].request("batch/0"), cases[4].request("batch/1"),
		traceCase{"unknown", "eth_unknownFixtureMethod", []any{}}.request("batch/2")))
	as, a, _ := invokeRPC(plain, body)
	bs, b, _ := invokeRPC(traced, body)
	assertRPCParity(t, "mixed batch", as, bs, a, b)
	t.Logf("%d generated recorded-fixture pairs and one mixed batch answered equally", (warmDraws+1)*len(cases))
}
