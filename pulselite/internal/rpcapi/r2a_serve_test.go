package rpcapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/pulsechainlite/pulselite/internal/chain"
	"github.com/pulsechainlite/pulselite/internal/exec"
	"github.com/pulsechainlite/pulselite/internal/status"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

const (
	// Public server bounds and retention defaults.
	probeBatchItems    = 100
	probeBatchBytes    = 25 * 1024 * 1024
	probeRPCTimeout    = 25 * time.Second
	probeHeaderTimeout = 10 * time.Second
	probeHeadersBehind = 8192
	probeLogWindow     = 1024
	probeReorgWindow   = 128
	// The R0 warm fixture uses block 2 with real trie proofs and a Storage EVM.
	probeStateBlocks = 2
	// Match fixtureRPC's configured eth_call gas cap for the verified executor.
	probeCallGasLimit = 50_000_000
	// The oldest head observation needs the incumbent tip oracle's 20 bodies.
	probeTipBodies = 20
)

type serveEntry struct {
	Method string `json:"method"`
	Params []any  `json:"params"`
	Result string `json:"result"`
}

type serveFixture struct {
	Entries   []serveEntry           `json:"entries"`
	Execution *serveExecutionFixture `json:"execution_fixture,omitempty"`
}

type serveExecutionFixture struct {
	Head         *types.Header     `json:"head"`
	Witness      *verified.Fixture `json:"witness"`
	Precompiles  []common.Address  `json:"precompiles"`
	CallGasLimit uint64            `json:"call_gas_limit"`
}

type serveStoreRead struct {
	From common.Address
	To   common.Address
	Data common.Hash
}

type serveReplayAPI struct {
	balances map[common.Address]string
	calls    map[serveStoreRead]string
}

func (api *serveReplayAPI) GetBalance(address common.Address, block rpc.BlockNumber) (string, error) {
	if result, found := api.balances[address]; found && block == probeStateBlocks {
		return result, nil
	}
	return "", ErrNotInWindow
}

func (api *serveReplayAPI) Call(args serveStoreRead, block rpc.BlockNumber) (string, error) {
	if result, found := api.calls[args]; found && block == probeStateBlocks {
		return result, nil
	}
	return "", ErrNotInWindow
}

func makeServeReplay(t *testing.T, fixture serveFixture) *rpc.Server {
	t.Helper()
	control := &serveReplayAPI{
		balances: map[common.Address]string{},
		calls:    map[serveStoreRead]string{},
	}
	for _, entry := range fixture.Entries {
		switch entry.Method {
		case "eth_getBalance":
			control.balances[entry.Params[0].(common.Address)] = entry.Result
		case "eth_call":
			args := entry.Params[0].(map[string]any)
			key := serveStoreRead{
				From: args["from"].(common.Address),
				To:   args["to"].(common.Address),
				Data: args["data"].(common.Hash),
			}
			control.calls[key] = entry.Result
		default:
			t.Fatalf("unexpected replay method %s", entry.Method)
		}
	}
	srv := rpc.NewServer()
	t.Cleanup(srv.Stop)
	srv.SetBatchLimits(probeBatchItems, probeBatchBytes)
	if err := srv.RegisterName("eth", control); err != nil {
		t.Fatal(err)
	}
	return srv
}

func makeServeFixture(t *testing.T, includeExecution bool) (*rpc.Server, serveFixture) {
	t.Helper()
	tc := testutil.NewChain(probeStateBlocks)
	ch, err := chain.Open("", tc.Config, chain.Windows{Headers: probeHeadersBehind, Logs: probeLogWindow, Reorg: probeReorgWindow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ch.Close() })
	ch.AddHeader(tc.Genesis.Header())
	for _, b := range tc.Blocks {
		ch.AddHeader(b.Header())
	}
	head := tc.Blocks[len(tc.Blocks)-1]
	if _, err := ch.SetHead(head.Hash()); err != nil {
		t.Fatal(err)
	}
	at := hexutil.EncodeUint64(head.NumberU64())
	state := tc.State(head.Root())
	fixture := serveFixture{}
	// Distinct accounts and slots give independently observable warm results.
	for _, address := range []common.Address{tc.Sender, tc.Store} {
		fixture.Entries = append(fixture.Entries, serveEntry{
			Method: "eth_getBalance", Params: []any{address, at},
			Result: state.GetBalance(address).Hex(),
		})
	}
	for _, number := range []int64{1, testutil.GenesisSlots} {
		slot := common.BigToHash(big.NewInt(number))
		fixture.Entries = append(fixture.Entries, serveEntry{
			Method: "eth_call", Params: []any{map[string]any{"from": tc.Sender, "to": tc.Store, "data": slot}, at},
			Result: state.GetState(tc.Store, slot).Hex(),
		})
	}
	// Capture production proof requests, then run the actual server against
	// that capture with its caches populated. Fixture replies independently
	// come from the complete generated state trie above.
	record := verified.NewRecorder(&testutil.Backend{C: tc})
	capture := fixtureRPC(t, tc.Config, ch, record, true)
	replay := &verified.Replay{F: record.F}
	check := func(handler http.Handler, i int, entry serveEntry) {
		t.Helper()
		c := traceCase{method: entry.Method, params: entry.Params}
		code, body, _ := invokeRPC(handler, c.request(strconv.Itoa(i)))
		var decoded struct {
			Result string
		}
		if code != http.StatusOK || json.Unmarshal(body, &decoded) != nil || decoded.Result != entry.Result {
			t.Fatalf("fixture case %d: expected %s, got HTTP %d %s", i, entry.Result, code, body)
		}
	}
	for i, entry := range fixture.Entries {
		check(capture, i, entry)
	}
	if includeExecution {
		header := head.Header()
		ref := verified.BlockRef{Hash: head.Hash(), Number: head.NumberU64()}
		// revm loads the warmed coinbase account when initializing the EVM.
		if _, err := record.Proofs(context.Background(), ref, []verified.ProofRequest{{Address: header.Coinbase}}); err != nil {
			t.Fatal(err)
		}
		rules := tc.Config.Rules(header.Number, header.Difficulty.Sign() == 0, header.Time)
		precompiles := slices.Clone(vm.ActivePrecompiles(rules))
		slices.SortFunc(precompiles, func(a, b common.Address) int { return bytes.Compare(a[:], b[:]) })
		fixture.Execution = &serveExecutionFixture{header, record.F, precompiles, probeCallGasLimit}
	}
	srv := fixtureRPC(t, tc.Config, ch, replay, true)
	srv.SetBatchLimits(probeBatchItems, probeBatchBytes)
	for i, entry := range fixture.Entries {
		check(srv, i, entry)
	}
	before := replay.Requests
	for i, entry := range fixture.Entries {
		check(srv, i, entry)
	}
	if replay.Requests != before {
		t.Fatalf("fixture was not warm: %d proof requests", replay.Requests-before)
	}
	return srv, fixture
}

type probeConnection struct{}

func runServeFixture(t *testing.T, rpcServer *rpc.Server, countAllocations bool) {
	t.Helper()
	incumbent := node.NewHTTPHandlerStack(rpcServer, nil, []string{"*"}, nil)
	clocked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var before, after runtime.MemStats
		if countAllocations {
			runtime.ReadMemStats(&before)
		}
		start := time.Now()
		incumbent.ServeHTTP(w, r)
		elapsed := time.Since(start)
		if countAllocations {
			runtime.ReadMemStats(&after)
			w.Header().Set("x-litepulse-alloc-count", strconv.FormatUint(after.Mallocs-before.Mallocs, 10))
			w.Header().Set("x-litepulse-alloc-bytes", strconv.FormatUint(after.TotalAlloc-before.TotalAlloc, 10))
		}
		// TimeoutHandler's buffer commits headers when this function returns.
		w.Header().Set("x-litepulse-serve-ns", strconv.FormatInt(elapsed.Nanoseconds(), 10))
	})
	wrapped := new(status.Service).Wrap(http.TimeoutHandler(clocked, probeRPCTimeout, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"request timed out"}}`))
	var nextID atomic.Uint64
	server := &http.Server{
		ReadHeaderTimeout: probeHeaderTimeout,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, probeConnection{}, nextID.Add(1))
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("x-litepulse-connection", strconv.FormatUint(r.Context().Value(probeConnection{}).(uint64), 10))
			wrapped.ServeHTTP(w, r)
		}),
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fmt.Println("READY", listener.Addr())
	if err := server.Serve(listener); err != nil {
		t.Fatal(err)
	}
}

func TestR2aServeProbe(t *testing.T) {
	switch mode := os.Getenv("R2A_SERVE_MODE"); mode {
	case "fixture", "verified-fixture":
		_, fixture := makeServeFixture(t, mode == "verified-fixture")
		if err := json.NewEncoder(os.Stdout).Encode(fixture); err != nil {
			t.Fatal(err)
		}
	case "serve", "alloc":
		srv, _ := makeServeFixture(t, false)
		runServeFixture(t, srv, mode == "alloc")
	case "replay", "replay-alloc":
		_, fixture := makeServeFixture(t, false)
		runServeFixture(t, makeServeReplay(t, fixture), mode == "replay-alloc")
	case "head-check", "head-timing":
		count, err := strconv.Atoi(os.Getenv("R2A_SERVE_HEAD_DRAWS"))
		if err != nil || count < 1 {
			t.Fatal("R2A_SERVE_HEAD_DRAWS must be positive")
		}
		runHeadProbe(t, count, mode == "head-check")
	default:
		t.Skip("fixture runner requires R2A_SERVE_MODE")
	}
}

type headCase struct {
	name    string
	params  []any
	compute func() (any, error)
}

type headSample struct {
	Head       uint64 `json:"head"`
	Method     string `json:"method"`
	CacheFirst bool   `json:"cache_first"`
	PrepareNS  int64  `json:"prepare_ns"`
	DirectNS   int64  `json:"direct_ns"`
	CachedNS   int64  `json:"cached_ns"`
	Retained   int    `json:"retained_bytes"`
}

func headCases(api *EthAPI, block *types.Block) []headCase {
	ctx := context.Background()
	hash := block.Hash()
	tx := block.Transactions()[0].Hash()
	percentiles := []float64{50} // Frozen pilot request.
	return []headCase{
		{"eth_gasPrice", []any{}, func() (any, error) { return api.GasPrice(ctx) }},
		{"eth_maxPriorityFeePerGas", []any{}, func() (any, error) { return api.MaxPriorityFeePerGas(ctx) }},
		{"eth_feeHistory", []any{"0x1", "latest", percentiles}, func() (any, error) {
			return api.FeeHistory(ctx, math.HexOrDecimal64(1), rpc.LatestBlockNumber, percentiles)
		}},
		{"eth_getBlockByHash", []any{hash, true}, func() (any, error) { return api.GetBlockByHash(ctx, hash, true) }},
		{"eth_getLogs", []any{FilterQuery{BlockHash: &hash}}, func() (any, error) {
			return api.GetLogs(ctx, FilterQuery{BlockHash: &hash})
		}},
		{"eth_getTransactionReceipt", []any{tx}, func() (any, error) { return api.GetTransactionReceipt(ctx, tx) }},
	}
}

func runHeadProbe(t *testing.T, draws int, equalityOnly bool) {
	t.Helper()
	// A generated complete 8,193-header window followed by genuine parent
	// links and signed transaction bodies. Keep the header state in memory
	// like the warm lookup and retain the incumbent's body window.
	tc := testutil.NewChain(probeStateBlocks)
	ch, err := chain.Open("", tc.Config, chain.Windows{Headers: probeHeadersBehind, Logs: probeLogWindow, Reorg: probeReorgWindow})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	e := exec.New(tc.Config, nil, ch, 0)
	api := NewEthAPI(&Backend{Chain: ch, Exec: e})
	rpcServer := rpc.NewServer()
	defer rpcServer.Stop()
	if err := rpcServer.RegisterName("eth", api); err != nil {
		t.Fatal(err)
	}
	out := json.NewEncoder(os.Stdout)
	parent := tc.Genesis.Header()
	ch.AddHeader(parent)
	genesisTime := parent.Time
	// The pilot's execution heads are 10 seconds apart.
	const secondsPerBlock = 10
	for i := uint64(1); i <= probeHeadersBehind+uint64(draws)-1; i++ {
		h := types.CopyHeader(tc.Blocks[0].Header())
		h.Number = new(big.Int).SetUint64(i)
		h.Time = genesisTime + i*secondsPerBlock
		h.ParentHash = parent.Hash()
		if i+probeTipBodies < probeHeadersBehind {
			h.TxHash, h.ReceiptHash, h.Bloom, h.GasUsed = types.EmptyTxsHash, types.EmptyReceiptsHash, types.Bloom{}, 0
			ch.AddHeader(h)
			parent = h
			continue
		}
		// One transfer and one synthetic event exercise full transaction and
		// receipt formatting, with a unique transaction key at each head.
		tx := types.NewTx(&types.LegacyTx{Nonce: i, To: &tc.Store, Gas: 21000, GasPrice: big.NewInt(2_000_000_000)})
		tx, err = types.SignTx(tx, types.LatestSigner(tc.Config), tc.Key)
		if err != nil {
			t.Fatal(err)
		}
		receipt := &types.Receipt{Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: tx.Gas(), Logs: []*types.Log{{Address: tc.Store}}}
		receipt.Bloom = types.CreateBloom(receipt)
		h.GasUsed = tx.Gas()
		receipts := types.Receipts{receipt}
		block := types.NewBlock(h, &types.Body{Transactions: []*types.Transaction{tx}}, receipts, trie.NewStackTrie(nil))
		ch.AddBlock(block)
		if err := ch.SetReceipts(block.Hash(), receipts); err != nil {
			t.Fatal(err)
		}
		parent = block.Header()
		if i < probeHeadersBehind {
			continue
		}
		if _, err := ch.SetHead(block.Hash()); err != nil {
			t.Fatal(err)
		}
		_, canonical, _ := ch.Stats()
		if canonical != probeHeadersBehind+1 {
			t.Fatalf("head %d has %d canonical headers", i, canonical)
		}
		for j, test := range headCases(api, block) {
			encode := func() []byte {
				v, err := test.compute()
				if err != nil {
					t.Fatal(err)
				}
				answer, err := json.Marshal(v)
				if err != nil || bytes.Equal(answer, []byte("null")) {
					t.Fatalf("%s: bad response %q (%v)", test.name, answer, err)
				}
				return answer
			}
			start := time.Now()
			encoded := encode()
			cache := map[string][]byte{test.name: encoded}
			prepare := time.Since(start)
			if equalityOnly {
				c := traceCase{method: test.name, params: test.params}
				code, body, _ := invokeRPC(rpcServer, c.request("head-check"))
				var packet struct{ Result json.RawMessage }
				if code != http.StatusOK || json.Unmarshal(body, &packet) != nil || !bytes.Equal(encoded, packet.Result) {
					t.Fatalf("head %d %s: computed %s, HTTP %d %s", i, test.name, encoded, code, body)
				}
				continue
			}
			// A head cache is discarded on the next canonical head. One
			// cached answer is transmitted as immutable encoded result bytes.
			cacheFirst := (int(i)+j)%2 == 0
			var direct, cached []byte
			var directElapsed, cachedElapsed time.Duration
			readCache := func() {
				start := time.Now()
				cached = cache[test.name]
				cachedElapsed = time.Since(start)
			}
			compute := func() {
				start := time.Now()
				direct = encode()
				directElapsed = time.Since(start)
			}
			if cacheFirst {
				readCache()
				compute()
			} else {
				compute()
				readCache()
			}
			if !bytes.Equal(cached, direct) {
				t.Fatalf("head %d: unequal %s", i, test.name)
			}
			if err := out.Encode(headSample{
				i, test.name, cacheFirst, prepare.Nanoseconds(), directElapsed.Nanoseconds(), cachedElapsed.Nanoseconds(), len(encoded),
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
}
