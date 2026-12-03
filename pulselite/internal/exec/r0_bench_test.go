package exec

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

type warmEVM func(*verified.Reader, *state.StateDB) (*vm.EVM, *core.GasPool, error)

// benchmarkWarmApply runs the interpreter against a newly opened StateDB on
// each iteration. The verified trie/code cache survives between iterations.
// apply-ns/op isolates ApplyMessage, including its synchronous state reads.
func benchmarkWarmApply(
	b *testing.B, ex *Executor, head *types.Header, msg *core.Message, newEVM warmEVM,
	check func(*core.ExecutionResult) bool,
) {
	b.Helper()
	ctx := context.Background()
	at := refOf(head)
	var elapsed time.Duration
	b.ReportAllocs()
	for b.Loop() {
		stats, err := ex.src.Run(ctx, head.Root, at, ex.MaxRounds, func(r *verified.Reader) error {
			sdb, err := state.NewWithReader(head.Root, ex.src.StateDatabase(), r)
			if err != nil {
				return err
			}
			evm, gp, err := newEVM(r, sdb)
			if err != nil {
				return err
			}
			input := copyMsg(msg)
			start := time.Now()
			res, err := core.ApplyMessage(evm, input, gp)
			elapsed += time.Since(start)
			if err != nil {
				return err
			}
			if !check(res) {
				b.Fatalf("unexpected execution result: gas=%d err=%v", res.UsedGas, res.Err)
			}
			return sdb.Error()
		})
		if err != nil || stats.Rounds != 1 || stats.Fetched != 0 {
			b.Fatalf("expected an entirely warm round, stats=%+v err=%v", stats, err)
		}
	}
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "apply-ns/op")
}

func BenchmarkR0EVMGenerated(b *testing.B) {
	// Match TestCallAndEstimate's generated head and sample keys.
	const fixtureBlocks = 4
	const readSlot = 2
	const freshSlot = 77777
	tc := testutil.NewChain(fixtureBlocks)
	head := tc.Blocks[len(tc.Blocks)-1].Header()
	slot := common.BigToHash(bigInt(readSlot))
	want := tc.State(head.Root).GetState(tc.Store, slot)
	cases := []struct {
		name  string
		data  []byte
		check func(*core.ExecutionResult) bool
	}{
		{"sload", slot.Bytes(), func(res *core.ExecutionResult) bool {
			return res.Err == nil && common.BytesToHash(res.Return()) == want
		}},
		{"sstore_new_slot", testutil.StoreCall(common.BigToHash(bigInt(freshSlot)), common.BigToHash(common.Big1)), func(res *core.ExecutionResult) bool {
			return res.Err == nil && res.UsedGas > params.TxGas
		}},
	}
	for _, tcCase := range cases {
		b.Run(tcCase.name, func(b *testing.B) {
			ex, ch := newExecutor(b, tc.Config, &testutil.Backend{C: tc})
			ch.AddHeader(head)
			msg := callMsg(tc.Sender, tc.Store, tcCase.data)
			res, err := ex.Call(context.Background(), head, msg)
			if err != nil || !tcCase.check(res) {
				b.Fatalf("fixture warmup failed: %v", err)
			}
			benchmarkWarmApply(b, ex, head, msg, func(r *verified.Reader, sdb *state.StateDB) (*vm.EVM, *core.GasPool, error) {
				blockCtx := core.NewEVMBlockContext(head, ex.NewChainContext(r), nil)
				return vm.NewEVM(blockCtx, sdb, ex.cfg, vm.Config{NoBaseFee: true}), new(core.GasPool).AddGas(math.MaxUint64), nil
			}, tcCase.check)
		})
	}
}

func BenchmarkR0EVMRecorded(b *testing.B) {
	f, block := loadBlockFixture(b)
	ex, ch := newExecutor(b, params.PulseChainConfig, &verified.Replay{F: f.Witness})
	ch.AddHeader(f.Parent)
	validated, err := ex.ExecuteBlock(context.Background(), block, f.Parent)
	if err != nil {
		b.Fatal(err)
	}
	if err := Validate(block, validated); err != nil {
		b.Fatal(err)
	}
	// Take the first transaction with calldata to an existing address. Execute
	// its prefix outside ApplyMessage timing to reconstruct its actual prestate.
	header := block.Header()
	signer := types.MakeSigner(ex.cfg, header.Number, header.Time)
	var messages []*core.Message
	for _, tx := range block.Transactions() {
		msg, err := core.TransactionToMessage(tx, signer, header.BaseFee)
		if err != nil {
			b.Fatal(err)
		}
		messages = append(messages, msg)
		if tx.To() != nil && len(tx.Data()) > 0 {
			break
		}
	}
	if len(messages) == 0 || messages[len(messages)-1].To == nil || len(messages[len(messages)-1].Data) == 0 {
		b.Fatal("no recipient transaction with calldata in recorded block")
	}
	i := len(messages) - 1
	want := validated.Receipts[i]
	b.Logf("block=%d tx_index=%d gas=%d receipt_status=%d", block.NumberU64(), i, want.GasUsed, want.Status)
	benchmarkWarmApply(b, ex, f.Parent, messages[i], func(r *verified.Reader, sdb *state.StateDB) (*vm.EVM, *core.GasPool, error) {
		blockCtx := core.NewEVMBlockContext(header, ex.NewChainContext(r), nil)
		evm := vm.NewEVM(blockCtx, sdb, ex.cfg, vm.Config{})
		gp := new(core.GasPool).AddGas(header.GasLimit)
		if br := block.BeaconRoot(); br != nil {
			core.ProcessBeaconBlockRoot(*br, evm)
		}
		if ex.cfg.IsPrague(header.Number, header.Time) {
			core.ProcessParentBlockHash(header.ParentHash, evm)
		}
		var usedGas uint64
		for j, prefix := range messages[:i] {
			tx := block.Transactions()[j]
			sdb.SetTxContext(tx.Hash(), j)
			if _, err := core.ApplyTransactionWithEVM(copyMsg(prefix), gp, sdb, header.Number, block.Hash(), header.Time, tx, &usedGas, evm); err != nil {
				return nil, nil, err
			}
		}
		sdb.SetTxContext(block.Transactions()[i].Hash(), i)
		return evm, gp, nil
	}, func(res *core.ExecutionResult) bool {
		return res.UsedGas == want.GasUsed && res.Failed() == (want.Status == types.ReceiptStatusFailed)
	})
}

func BenchmarkR0Clock(b *testing.B) {
	var elapsed time.Duration
	for b.Loop() {
		start := time.Now()
		elapsed += time.Since(start)
	}
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "clock-ns/op")
}
