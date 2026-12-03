package exec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/gasestimator"
	"github.com/ethereum/go-ethereum/params"
	"github.com/pulsechainlite/pulselite/internal/proof"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

const (
	// R0's generated state header and slots.
	probeFixtureBlocks = 4
	probeReadSlot      = 2
	probeFreshSlot     = 77777
	// Index fixed by the recorded workload.
	probeTimedTx = 1
	// Same caps as the existing generated Go estimate test and production estimator.
	probeEstimateCap        = 30_000_000
	probeEstimateErrorRatio = 0.015
)

type probeLog struct {
	Address common.Address `json:"address"`
	Topics  []common.Hash  `json:"topics"`
	Data    hexutil.Bytes  `json:"data"`
}

type probeOutcome struct {
	Gas      uint64        `json:"gas"`
	Status   string        `json:"status"`
	Output   hexutil.Bytes `json:"output"`
	Logs     []probeLog    `json:"logs"`
	Estimate *uint64       `json:"estimate"`
}

type probeInput struct {
	From       common.Address   `json:"from"`
	To         *common.Address  `json:"to"`
	Nonce      uint64           `json:"nonce"`
	Value      *hexutil.Big     `json:"value"`
	Gas        uint64           `json:"gas"`
	Fee        *hexutil.Big     `json:"fee"`
	Tip        *hexutil.Big     `json:"tip"`
	Typed      bool             `json:"typed"`
	Data       hexutil.Bytes    `json:"data"`
	AccessList types.AccessList `json:"access_list"`
	Coinbase   *common.Address  `json:"coinbase_override,omitempty"`
}

type probeCase struct {
	Name   string       `json:"name"`
	Input  probeInput   `json:"input"`
	Result probeOutcome `json:"result"`
}

type probeDataset struct {
	Head         *types.Header     `json:"head"`
	Parent       *types.Header     `json:"parent,omitempty"`
	Witness      *verified.Fixture `json:"witness"`
	Cases        []probeCase       `json:"cases"`
	Transactions []probeCase       `json:"transactions"`
	Precompiles  []common.Address  `json:"precompiles"`
	Unavailable  map[string]string `json:"unavailable"`
}

type probeSlot struct {
	address common.Address
	slot    common.Hash
}

// probeMemory supplies only verified prestate and distinguishes absence from
// an uncaptured read. The replay arms build their own indexes from the proof input.
type probeMemory struct {
	accounts map[common.Address]*types.StateAccount
	slots    map[probeSlot]common.Hash
	codes    map[common.Hash][]byte
}

func (m probeMemory) Account(addr common.Address) (*types.StateAccount, error) {
	acc, ok := m.accounts[addr]
	if !ok {
		return nil, fmt.Errorf("missing account %s", addr)
	}
	if acc == nil {
		return nil, nil
	}
	return acc.Copy(), nil
}

func (m probeMemory) Storage(addr common.Address, slot common.Hash) (common.Hash, error) {
	if value, ok := m.slots[probeSlot{addr, slot}]; ok {
		return value, nil
	}
	if acc, ok := m.accounts[addr]; ok && (acc == nil || acc.Root == types.EmptyRootHash) {
		return common.Hash{}, nil
	}
	return common.Hash{}, fmt.Errorf("missing storage %s:%s", addr, slot)
}

func (m probeMemory) Code(addr common.Address, hash common.Hash) ([]byte, error) {
	if hash == types.EmptyCodeHash {
		return nil, nil
	}
	code, ok := m.codes[hash]
	if !ok {
		return nil, fmt.Errorf("missing code %s:%s", addr, hash)
	}
	return code, nil
}

func (m probeMemory) CodeSize(addr common.Address, hash common.Hash) (int, error) {
	code, err := m.Code(addr, hash)
	return len(code), err
}

func newProbeMemory(root common.Hash, number uint64, f *verified.Fixture) (probeMemory, error) {
	m := probeMemory{make(map[common.Address]*types.StateAccount), make(map[probeSlot]common.Hash), make(map[common.Hash][]byte)}
	prefix := strconv.FormatUint(number, 10) + ":"
	slots := make(map[string][]proof.StorageResult)
	for key, sp := range f.Slots {
		rest, atRoot := strings.CutPrefix(key, prefix)
		if accountKey, _, ok := strings.Cut(rest, ":"); atRoot && ok {
			slots[prefix+accountKey] = append(slots[prefix+accountKey], sp)
		}
	}
	for key, account := range f.Accounts {
		addressText, ok := strings.CutPrefix(key, prefix)
		if !ok {
			continue
		}
		addr := common.HexToAddress(addressText)
		bundle := *account
		bundle.StorageProof = slots[key]
		checked, err := proof.VerifyAccount(root, addr, &bundle)
		if err != nil {
			return m, err
		}
		m.accounts[addr] = checked.Account
		for slot, value := range checked.Storage {
			m.slots[probeSlot{addr, slot}] = value
		}
		if code, ok := f.Codes[key]; ok {
			if crypto.Keccak256Hash(code) != account.CodeHash {
				return m, fmt.Errorf("invalid code for %s", addr)
			}
			m.codes[account.CodeHash] = code
		}
	}
	return m, nil
}

func makeProbeInput(msg *core.Message, typed bool) probeInput {
	fee := msg.GasPrice
	if typed {
		fee = msg.GasFeeCap
	}
	return probeInput{msg.From, msg.To, msg.Nonce, (*hexutil.Big)(msg.Value), msg.GasLimit,
		(*hexutil.Big)(fee), (*hexutil.Big)(msg.GasTipCap), typed, msg.Data, msg.AccessList, nil}
}

func probeResult(result *core.ExecutionResult, sdb *state.StateDB, hash common.Hash, head *types.Header) probeOutcome {
	status := "success"
	switch {
	case errors.Is(result.Err, vm.ErrExecutionReverted):
		status = "revert"
	case result.Err != nil:
		status = "halt"
	}
	raw := sdb.GetLogs(hash, head.Number.Uint64(), head.Hash(), head.Time)
	logs := make([]probeLog, 0, len(raw))
	for _, entry := range raw {
		topics := append([]common.Hash{}, entry.Topics...)
		logs = append(logs, probeLog{entry.Address, topics, entry.Data})
	}
	return probeOutcome{result.UsedGas, status, result.ReturnData, logs, nil}
}

type probeRun struct {
	ex       *Executor
	head     *types.Header
	root     common.Hash
	memory   probeMemory
	msg      *core.Message
	block    *types.Block
	prefix   []*core.Message
	estimate bool
	coinbase *common.Address
}

type probeSample struct {
	Preparation    int64  `json:"preparation_ns"`
	Execution      int64  `json:"execution_ns"`
	Allocations    uint64 `json:"allocations"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
}

func (p probeRun) run(countAllocations bool) (probeOutcome, probeSample, error) {
	var sample probeSample
	var before, after runtime.MemStats
	if countAllocations {
		runtime.ReadMemStats(&before)
	}
	start := time.Now()
	sdb, err := state.NewWithReader(p.root, p.ex.src.StateDatabase(), p.memory)
	if err != nil {
		return probeOutcome{}, sample, err
	}
	cc := p.ex.NewChainContext(nil)
	blockContext := core.NewEVMBlockContext(p.head, cc, p.coinbase)
	evm := vm.NewEVM(blockContext, sdb, p.ex.cfg, vm.Config{NoBaseFee: p.block == nil})
	gp := new(core.GasPool).AddGas(math.MaxUint64)
	hash := common.Hash{}
	if p.block != nil {
		gp = new(core.GasPool).AddGas(p.head.GasLimit)
		var usedGas uint64
		for i, input := range p.prefix {
			tx := p.block.Transactions()[i]
			sdb.SetTxContext(tx.Hash(), i)
			if _, err := core.ApplyTransactionWithEVM(copyMsg(input), gp, sdb, p.head.Number, p.block.Hash(), p.head.Time, tx, &usedGas, evm); err != nil {
				return probeOutcome{}, sample, err
			}
		}
		hash = p.block.Transactions()[len(p.prefix)].Hash()
	}
	sdb.SetTxContext(hash, len(p.prefix))
	msg := copyMsg(p.msg)
	opts := &gasestimator.Options{Config: p.ex.cfg, Chain: cc, Header: p.head, State: sdb, ErrorRatio: probeEstimateErrorRatio}
	sample.Preparation = time.Since(start).Nanoseconds()

	if p.estimate {
		start = time.Now()
		gas, revert, err := gasestimator.Estimate(context.Background(), msg, opts, probeEstimateCap)
		sample.Execution = time.Since(start).Nanoseconds()
		if err != nil {
			return probeOutcome{}, sample, fmt.Errorf("estimate (revert %x): %w", revert, err)
		}
		if sdb.Error() != nil {
			return probeOutcome{}, sample, sdb.Error()
		}
		if countAllocations {
			runtime.ReadMemStats(&after)
			sample.Allocations = after.Mallocs - before.Mallocs
			sample.AllocatedBytes = after.TotalAlloc - before.TotalAlloc
		}
		// Compare the effect of the returned estimate by running at that limit.
		msg.GasLimit = gas
		result, err := core.ApplyMessage(evm, msg, gp)
		if err != nil {
			return probeOutcome{}, sample, err
		}
		out := probeResult(result, sdb, hash, p.head)
		out.Estimate = &gas
		return out, sample, sdb.Error()
	}
	start = time.Now()
	result, err := core.ApplyMessage(evm, msg, gp)
	sample.Execution = time.Since(start).Nanoseconds()
	if countAllocations {
		runtime.ReadMemStats(&after)
		sample.Allocations = after.Mallocs - before.Mallocs
		sample.AllocatedBytes = after.TotalAlloc - before.TotalAlloc
	}
	if err != nil {
		return probeOutcome{}, sample, err
	}
	return probeResult(result, sdb, hash, p.head), sample, sdb.Error()
}

func probePrecompiles(cfg *params.ChainConfig, header *types.Header) []common.Address {
	if rules := cfg.Rules(header.Number, header.Difficulty.Sign() == 0, header.Time); rules.IsShanghai && !rules.IsCancun {
		addresses := append([]common.Address(nil), vm.ActivePrecompiles(rules)...)
		slices.SortFunc(addresses, func(a, b common.Address) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
		return addresses
	}
	panic("fixture is outside the Shanghai EVM domain")
}

func generatedProbe(t *testing.T) (probeDataset, map[string]probeRun) {
	ctx := context.Background()
	tc := testutil.NewChain(probeFixtureBlocks)
	head := tc.Blocks[len(tc.Blocks)-1].Header()
	recorder := verified.NewRecorder(&testutil.Backend{C: tc})
	ex, ch := newExecutor(t, tc.Config, recorder)
	ch.AddHeader(head)
	// revm warms the coinbase by loading its account. Supply its proof without
	// adding the read to the Go interpreter path.
	if _, err := recorder.Proofs(ctx, refOf(head), []verified.ProofRequest{{Address: head.Coinbase}}); err != nil {
		t.Fatal(err)
	}
	read := common.BigToHash(bigInt(probeReadSlot))
	fresh := common.BigToHash(bigInt(probeFreshSlot))
	store := testutil.StoreCall(fresh, common.BigToHash(common.Big1))
	// Use a real generated transaction's EOA recipient for the transfer.
	eoa := *tc.Blocks[len(tc.Blocks)-1].Transactions()[0].To()
	options := []struct {
		name     string
		msg      *core.Message
		estimate bool
	}{
		{"sload", callMsg(tc.Sender, tc.Store, read.Bytes()), false},
		{"sstore", callMsg(tc.Sender, tc.Store, store), false},
		{"estimate_transfer", callMsg(tc.Sender, eoa, nil), true},
		{"estimate_contract", callMsg(tc.Sender, tc.Store, store), true},
	}
	for _, option := range options {
		var err error
		if option.estimate {
			_, _, err = ex.EstimateGas(ctx, head, option.msg, probeEstimateCap)
		} else {
			_, err = ex.Call(ctx, head, option.msg)
		}
		if err != nil {
			t.Fatalf("generate witness for %s: %v", option.name, err)
		}
	}
	memory, err := newProbeMemory(head.Root, head.Number.Uint64(), recorder.F)
	if err != nil {
		t.Fatal(err)
	}
	dataset := probeDataset{Head: head, Witness: recorder.F, Precompiles: probePrecompiles(tc.Config, head)}
	runs := make(map[string]probeRun)
	for _, option := range options {
		p := probeRun{ex: ex, head: head, root: head.Root, memory: memory, msg: option.msg, estimate: option.estimate}
		out, _, err := p.run(false)
		if err != nil {
			t.Fatalf("generated %s: %v", option.name, err)
		}
		dataset.Cases = append(dataset.Cases, probeCase{option.name, makeProbeInput(option.msg, false), out})
		runs[option.name] = p
	}
	return dataset, runs
}

func recordedProbe(t *testing.T) (probeDataset, map[string]probeRun) {
	f, block := loadBlockFixture(t)
	ex, ch := newExecutor(t, params.PulseChainConfig, &verified.Replay{F: f.Witness})
	ch.AddHeader(f.Parent)
	for _, header := range f.Witness.Headers {
		ch.AddHeader(header)
	}
	head := block.Header()
	validated, err := ex.ExecuteBlock(context.Background(), block, f.Parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(block, validated); err != nil {
		t.Fatal(err)
	}
	memory, err := newProbeMemory(f.Parent.Root, f.Parent.Number.Uint64(), f.Witness)
	if err != nil {
		t.Fatal(err)
	}
	dataset := probeDataset{Head: head, Parent: f.Parent, Witness: f.Witness,
		Precompiles: probePrecompiles(params.PulseChainConfig, head), Unavailable: make(map[string]string)}
	signer := types.MakeSigner(ex.cfg, head.Number, head.Time)
	messages := make([]*core.Message, 0, len(block.Transactions()))
	runs := make(map[string]probeRun)
	for i, tx := range block.Transactions() {
		msg, err := core.TransactionToMessage(tx, signer, head.BaseFee)
		if err != nil {
			t.Fatal(err)
		}
		p := probeRun{ex: ex, head: head, root: f.Parent.Root, memory: memory, msg: msg, block: block, prefix: messages[:i]}
		out, _, err := p.run(false)
		name := fmt.Sprintf("tx_%d", i)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := validated.Receipts[i]
		if out.Gas != want.GasUsed || (out.Status == "success") != (want.Status == types.ReceiptStatusSuccessful) {
			t.Fatalf("%s: generated result differs from validated receipt", name)
		}
		dataset.Transactions = append(dataset.Transactions, probeCase{name, makeProbeInput(msg, tx.Type() == types.DynamicFeeTxType), out})
		messages = append(messages, msg)
		if i == probeTimedTx {
			runs[name] = p
		}
	}
	addRecordedCalls(t, &dataset, runs, ex, memory, validated.Receipts, block)
	return dataset, runs
}

func TestR2AExec(t *testing.T) {
	mode := os.Getenv("LP_EXEC_MODE")
	if mode == "" {
		t.Skip("set LP_EXEC_MODE to export or sample the execution fixture")
	}
	generated, runs := generatedProbe(t)
	recorded, mainnet := recordedProbe(t)
	for name, p := range mainnet {
		runs[name] = p
	}
	write := func(data any) {
		file, err := os.Create(os.Getenv("LP_EXEC_OUT"))
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if err := json.NewEncoder(file).Encode(data); err != nil {
			t.Fatal(err)
		}
		if err := file.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "export" {
		write([]probeDataset{generated, recorded})
		return
	}
	count, err := strconv.Atoi(os.Getenv("LP_EXEC_COUNT"))
	if err != nil || count < 1 {
		t.Fatal("LP_EXEC_COUNT must specify the registered positive sample count")
	}
	// The runner sends only names qualified by the cross-engine equality pass.
	rows := make(map[string][]probeSample)
	for _, name := range strings.Fields(os.Getenv("LP_EXEC_CASES")) {
		p, ok := runs[name]
		if !ok {
			t.Fatalf("unknown case %s", name)
		}
		for range count {
			_, sample, err := p.run(mode == "allocation")
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			rows[name] = append(rows[name], sample)
		}
	}
	write(rows)
}
