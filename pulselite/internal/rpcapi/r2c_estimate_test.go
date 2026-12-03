package rpcapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/pulsechainlite/pulselite/internal/chain"
	"github.com/pulsechainlite/pulselite/internal/exec"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

const (
	// Repeat the prior estimate on the fourth head and the same unused slot.
	estimateFixtureBlocks = 4
	estimateFreshSlot     = 77_777
	estimateDefaultCap    = 30_000_000 // Generated-chain block limit.
	estimateAtIntrinsic   = 21_000     // Shanghai intrinsic gas for an empty transfer.
	estimateNearWrite     = 50_000     // Above the prior raw SSTORE cost and below its padded result.
	estimateBelowWrite    = 42_000     // Below the prior 43,438 gas used by the write.
	estimateExplicitGas   = 70_000     // Enough for the write, with the quoted result below it.
	estimateGasGuard      = 12_000     // Minimum gas required by the child and left unspent on success.
	estimateMaxRounds     = 40         // Match the generated-chain executor's proof discovery budget.
	estimateStateWindow   = 120        // Match the in-process RPC tests' historical-state window.
)

type estimateProbeInput struct {
	From  common.Address  `json:"from"`
	To    common.Address  `json:"to"`
	Gas   *hexutil.Uint64 `json:"requested_gas"`
	Value *hexutil.Big    `json:"value"`
	Fee   *hexutil.Big    `json:"fee"`
	Tip   *hexutil.Big    `json:"tip"`
	Typed bool            `json:"typed"`
	Data  hexutil.Bytes   `json:"data"`
}

func (in estimateProbeInput) rpcArg() map[string]any {
	arg := map[string]any{"from": in.From, "to": in.To, "input": in.Data, "value": in.Value}
	if in.Gas != nil {
		arg["gas"] = in.Gas
	}
	if in.Typed {
		arg["maxFeePerGas"] = in.Fee
		arg["maxPriorityFeePerGas"] = in.Tip
	} else if in.Fee.ToInt().Sign() != 0 {
		arg["gasPrice"] = in.Fee
	}
	return arg
}

type estimateProbeOutcome struct {
	Estimate        *uint64 `json:"estimate,omitempty"`
	Code            *int    `json:"code,omitempty"`
	Class           string  `json:"class,omitempty"`
	Data            any     `json:"data,omitempty"`
	Message         string  `json:"message,omitempty"`
	BackendRequests int     `json:"backend_requests"`
}

type estimateProbeCase struct {
	Name  string               `json:"name"`
	Cap   uint64               `json:"rpc_cap"`
	Input estimateProbeInput   `json:"input"`
	Cold  estimateProbeOutcome `json:"cold"`
	Warm  estimateProbeOutcome `json:"warm"`
}

type estimateProbeFixture struct {
	Head        *types.Header       `json:"head"`
	Witness     *verified.Fixture   `json:"witness"`
	Precompiles []common.Address    `json:"precompiles"`
	Estimates   []estimateProbeCase `json:"estimates"`
}

func estimateAmount(amount int64) *hexutil.Big { return (*hexutil.Big)(big.NewInt(amount)) }

func estimateMessage(from, to common.Address, data []byte) estimateProbeInput {
	return estimateProbeInput{
		From: from, To: to, Data: data, Value: estimateAmount(0),
		Fee: estimateAmount(0), Tip: estimateAmount(0),
	}
}

func makeEstimateCases(t *testing.T) (*testutil.Chain, []estimateProbeCase) {
	t.Helper()
	reverter := common.BigToAddress(big.NewInt(0xe57100))
	child := common.BigToAddress(big.NewInt(0xe57101))
	forwarder := common.BigToAddress(big.NewInt(0xe57102))
	poor := common.BigToAddress(big.NewInt(0xe57103))
	valueBudget := common.BigToAddress(big.NewInt(0xe57104))
	empty := common.BigToAddress(big.NewInt(0xe57105))
	// Return the 32-byte encoding of 42 as revert data.
	revert := []byte{0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xfd}
	guardGas := uint16(estimateGasGuard)
	// Child reverts when its GAS is below the guard and returns immediately otherwise.
	guard := []byte{0x61, byte(guardGas >> 8), byte(guardGas), 0x5a, 0x10, 0x60, 9, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd}
	// CALL requests all remaining GAS. Its actual forwarded amount is capped by EIP-150.
	forward := append([]byte{0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73}, child[:]...)
	forward = append(forward, 0x5a, 0xf1, 0x15)
	failure := byte(len(forward) + 4) // PC after PUSH1, immediate, JUMPI, STOP.
	forward = append(forward, 0x60, failure, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd)
	tc := testutil.NewChainWithAlloc(estimateFixtureBlocks, types.GenesisAlloc{
		reverter:    {Code: revert, Balance: big.NewInt(0)},
		child:       {Code: guard, Balance: big.NewInt(0)},
		forwarder:   {Code: forward, Balance: big.NewInt(0)},
		poor:        {Balance: big.NewInt((estimateAtIntrinsic - 1) * params.GWei)},
		valueBudget: {Balance: big.NewInt(60_000 * params.GWei)}, // Gives 50,000 gas after the test value is reserved.
	})
	eoa := *tc.Blocks[len(tc.Blocks)-1].Transactions()[0].To()
	// Including both value transfer and a zero-balance zero-fee call distinguishes affordability checks.
	transfer := estimateMessage(tc.Sender, eoa, nil)
	transfer.Value = estimateAmount(1)
	bareTransfer := estimateMessage(tc.Sender, eoa, nil)
	write := estimateMessage(tc.Sender, tc.Store, testutil.StoreCall(common.BigToHash(big.NewInt(estimateFreshSlot)), common.Hash{31: 1}))
	withGas := func(in estimateProbeInput, gas uint64) estimateProbeInput {
		given := hexutil.Uint64(gas)
		in.Gas = &given
		return in
	}
	emptyValue := estimateMessage(empty, eoa, nil)
	emptyValue.Value = estimateAmount(1)
	emptyFee := estimateMessage(empty, eoa, nil)
	emptyFee.Fee = estimateAmount(params.GWei)
	poorWrite := write
	poorWrite.From, poorWrite.Fee = poor, estimateAmount(params.GWei)
	budgetWrite := write
	budgetWrite.From, budgetWrite.Fee = valueBudget, estimateAmount(params.GWei)
	budgetWrite.Value = estimateAmount(10_000 * params.GWei) // Subtract this before dividing the balance by the fee.
	maxFeeWrite := write
	maxFeeWrite.From, maxFeeWrite.Typed, maxFeeWrite.Fee = valueBudget, true, estimateAmount(2*params.GWei)
	makeCase := func(name string, cap uint64, input estimateProbeInput) estimateProbeCase {
		return estimateProbeCase{Name: name, Cap: cap, Input: input}
	}
	return tc, []estimateProbeCase{
		makeCase("transfer", estimateDefaultCap, transfer),
		makeCase("fresh_slot_write", estimateDefaultCap, write),
		makeCase("revert", estimateDefaultCap, estimateMessage(tc.Sender, reverter, nil)),
		makeCase("forwarded_gas", estimateDefaultCap, estimateMessage(tc.Sender, forwarder, nil)),
		makeCase("no_funds_for_value", estimateDefaultCap, emptyValue),
		makeCase("no_funds_for_gas", estimateDefaultCap, emptyFee),
		makeCase("zero_fee_and_balance", estimateDefaultCap, estimateMessage(empty, eoa, nil)),
		makeCase("caller_gas", estimateDefaultCap, withGas(write, estimateExplicitGas)),
		makeCase("caller_gas_below_intrinsic", estimateDefaultCap, withGas(bareTransfer, estimateAtIntrinsic-1)),
		makeCase("caller_gas_at_intrinsic", estimateDefaultCap, withGas(bareTransfer, estimateAtIntrinsic)),
		makeCase("caller_gas_too_low_for_write", estimateDefaultCap, withGas(write, estimateBelowWrite)),
		makeCase("rpc_cap_padding", estimateNearWrite, write),
		makeCase("rpc_cap_reject", estimateBelowWrite, write),
		makeCase("header_limit", 0, write), // Observe the bound with the server cap disabled.
		makeCase("caller_gas_above_header_limit", 0, withGas(write, 2*estimateDefaultCap)),
		makeCase("balance_reserves_value", estimateDefaultCap, budgetWrite),
		makeCase("balance_below_intrinsic", estimateDefaultCap, poorWrite),
		makeCase("balance_uses_fee_cap", estimateDefaultCap, maxFeeWrite),
	}
}

// The markers bracket the only RPC whose EVM entries the debugger records.
//
//go:noinline
func estimateProbeBegin(caseName, arm string) {
	fmt.Printf("LP_ESTIMATE_BEGIN %s %s\n", caseName, arm)
}

//go:noinline
func estimateProbeEnd() {
	fmt.Println("LP_ESTIMATE_END")
}

func observeEstimate(ctx context.Context, conn *rpc.Client, row *estimateProbeCase, at string, arm string) (out estimateProbeOutcome) {
	estimateProbeBegin(row.Name, arm)
	defer estimateProbeEnd()
	var gas hexutil.Uint64
	err := conn.CallContext(ctx, &gas, "eth_estimateGas", row.Input.rpcArg(), at)
	if err == nil {
		number := uint64(gas)
		out.Estimate = &number
		return out
	}
	var rpcErr rpc.Error
	var dataErr rpc.DataError
	if errors.As(err, &rpcErr) {
		code := rpcErr.ErrorCode()
		out.Code = &code
	}
	if errors.As(err, &dataErr) {
		out.Data = dataErr.ErrorData()
	}
	out.Message = err.Error()
	switch {
	case out.Data != nil && strings.Contains(out.Message, "revert"):
		out.Class = "revert"
	case strings.Contains(out.Message, "insufficient funds"):
		out.Class = "insufficient_funds"
	case strings.Contains(out.Message, "allowance"):
		out.Class = "gas_allowance"
	case strings.Contains(out.Message, "intrinsic gas"):
		out.Class = "intrinsic_gas"
	default:
		out.Class = "unclassified"
	}
	return out
}

func TestR2CEstimate(t *testing.T) {
	out := os.Getenv("LP_ESTIMATE_FIXTURE")
	if out == "" {
		t.Skip("set LP_ESTIMATE_FIXTURE to export the gas estimate fixture")
	}
	ctx := context.Background()
	tc, cases := makeEstimateCases(t)
	if wanted := os.Getenv("LP_ESTIMATE_CASE"); wanted != "" {
		cases = slices.DeleteFunc(cases, func(row estimateProbeCase) bool { return row.Name != wanted })
		if len(cases) == 0 {
			t.Fatalf("unknown estimate case %q", wanted)
		}
	}
	head := tc.Blocks[len(tc.Blocks)-1].Header()
	backend := &testutil.Backend{C: tc}
	record := verified.NewRecorder(backend)
	fresh := common.BigToHash(big.NewInt(estimateFreshSlot))
	// The two engines receive a proof even if only one observes the author or fresh slot.
	if _, err := record.Proofs(ctx, verified.BlockRef{Hash: head.Hash(), Number: head.Number.Uint64()}, []verified.ProofRequest{
		{Address: head.Coinbase},
		{Address: tc.Store, Slots: []common.Hash{fresh}},
	}); err != nil {
		t.Fatal(err)
	}
	for i := range cases {
		row := &cases[i]
		t.Run(row.Name, func(t *testing.T) {
			ch, err := chain.Open("", tc.Config, chain.Windows{Headers: probeHeadersBehind, Logs: probeLogWindow, Reorg: probeReorgWindow})
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			ch.AddHeader(tc.Genesis.Header())
			for _, block := range tc.Blocks {
				ch.AddHeader(block.Header())
			}
			if _, err := ch.SetHead(head.Hash()); err != nil {
				t.Fatal(err)
			}
			source := verified.NewSource(memorydb.New(), record, ch)
			executor := exec.New(tc.Config, source, ch, estimateMaxRounds)
			server := rpc.NewServer()
			defer server.Stop()
			if err := server.RegisterName("eth", NewEthAPI(&Backend{Chain: ch, Exec: executor, GasCap: row.Cap, StateWindow: estimateStateWindow})); err != nil {
				t.Fatal(err)
			}
			conn := rpc.DialInProc(server)
			defer conn.Close()
			at := hexutil.EncodeBig(head.Number)
			before := backend.Requests
			row.Cold = observeEstimate(ctx, conn, row, at, "cold")
			row.Cold.BackendRequests = backend.Requests - before
			before = backend.Requests
			row.Warm = observeEstimate(ctx, conn, row, at, "warm")
			row.Warm.BackendRequests = backend.Requests - before
			if row.Cold.Class == "unclassified" || row.Warm.Class == "unclassified" {
				t.Errorf("unclassified RPC outcome: cold %+v, warm %+v", row.Cold, row.Warm)
			}
		})
	}
	rules := tc.Config.Rules(head.Number, head.Difficulty.Sign() == 0, head.Time)
	precompiles := slices.Clone(vm.ActivePrecompiles(rules))
	slices.SortFunc(precompiles, func(a, b common.Address) int { return slices.Compare(a[:], b[:]) })
	result, err := json.MarshalIndent(estimateProbeFixture{head, record.F, precompiles, cases}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, append(result, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
