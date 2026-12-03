package exec

import (
	"context"
	"encoding/json"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/eth/gasestimator"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

type authorReader struct {
	probeMemory
	accounts []common.Address
}

func (r *authorReader) Account(addr common.Address) (*types.StateAccount, error) {
	r.accounts = append(r.accounts, addr)
	return r.probeMemory.Account(addr)
}

func authorReturnWord(prefix ...byte) []byte {
	// MSTORE the observed word at offset zero and return that 32-byte word.
	return append(prefix, byte(vm.PUSH0), byte(vm.MSTORE),
		byte(vm.PUSH1), common.HashLength, byte(vm.PUSH0), byte(vm.RETURN))
}

func TestR2CAuthor(t *testing.T) {
	dir := os.Getenv("LP_AUTHOR_OUT")
	if dir == "" {
		t.Skip("LP_AUTHOR_OUT names the author replay output directory")
	}

	// The test-chain generator leaves coinbase at zero. Use that address with
	// a returned marker and nonzero balance, separate from sender and target.
	author := common.Address{}
	marker := byte(0x2a)
	alloc := types.GenesisAlloc{
		author: {Balance: big.NewInt(int64(marker)), Code: authorReturnWord(byte(vm.PUSH1), marker)},
	}
	// Each observer exercises exactly one distinct way to use COINBASE.
	observers := []struct {
		name string
		code []byte
	}{
		{"unobserved", []byte{byte(vm.STOP)}},
		{"address_only", authorReturnWord(byte(vm.COINBASE))},
		{"balance", authorReturnWord(byte(vm.COINBASE), byte(vm.BALANCE))},
		{"code_size", authorReturnWord(byte(vm.COINBASE), byte(vm.EXTCODESIZE))},
		{"static_call", []byte{
			byte(vm.PUSH1), common.HashLength, byte(vm.PUSH0), byte(vm.PUSH0), byte(vm.PUSH0),
			byte(vm.COINBASE), byte(vm.GAS), byte(vm.STATICCALL), byte(vm.POP),
			byte(vm.PUSH1), common.HashLength, byte(vm.PUSH0), byte(vm.RETURN),
		}},
	}
	targets := make(map[string]common.Address)
	for i, observer := range observers {
		address := common.BytesToAddress([]byte{0xab, byte(i)})
		targets[observer.name] = address
		alloc[address] = types.Account{Balance: new(big.Int), Code: observer.code}
	}
	tc := testutil.NewChainWithAlloc(probeFixtureBlocks, alloc)
	head := tc.Blocks[len(tc.Blocks)-1].Header()
	if head.Coinbase != author {
		t.Fatal("unexpected generated author")
	}
	eoa := *tc.Blocks[len(tc.Blocks)-1].Transactions()[0].To()
	recorder := verified.NewRecorder(&testutil.Backend{C: tc})
	ex, ch := newExecutor(t, tc.Config, recorder)
	ch.AddHeader(head)
	at := refOf(head)
	for address := range alloc {
		answers, err := recorder.Proofs(context.Background(), at, []verified.ProofRequest{{Address: address}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = recorder.Codes(context.Background(), at, []verified.CodeRequest{{Address: address, Hash: answers[0].CodeHash}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := recorder.Proofs(context.Background(), at, []verified.ProofRequest{{Address: tc.Sender}, {Address: eoa}}); err != nil {
		t.Fatal(err)
	}
	memory, err := newProbeMemory(head.Root, head.Number.Uint64(), recorder.F)
	if err != nil {
		t.Fatal(err)
	}
	data := probeDataset{Head: head, Witness: recorder.F, Precompiles: probePrecompiles(tc.Config, head)}
	type row struct {
		Case     string           `json:"case"`
		Accounts []common.Address `json:"account_reads"`
	}
	var reads []row
	options := []string{"unobserved", "value_transfer", "address_only", "balance", "code_size", "static_call",
		"estimate_transfer", "paid_call", "author_recipient"}
	for _, name := range options {
		target := targets[name]
		switch name {
		case "estimate_transfer":
			target = eoa
		case "value_transfer", "paid_call":
			target = targets["unobserved"]
		case "author_recipient":
			target = author
		}
		msg := callMsg(tc.Sender, target, nil)
		if name == "value_transfer" {
			msg.Value = common.Big1
		}
		if name == "paid_call" {
			price := new(big.Int).Add(head.BaseFee, common.Big1)
			msg.GasPrice, msg.GasFeeCap, msg.GasTipCap = price, price, price
		}
		reader := &authorReader{probeMemory: memory}
		sdb, err := state.NewWithReader(head.Root, ex.src.StateDatabase(), reader)
		if err != nil {
			t.Fatal(err)
		}
		cc := ex.NewChainContext(nil)
		block := core.NewEVMBlockContext(head, cc, nil)
		var estimate *uint64
		if name == "estimate_transfer" {
			gas, _, err := gasestimator.Estimate(context.Background(), copyMsg(msg), &gasestimator.Options{
				Config: ex.cfg, Chain: cc, Header: head, State: sdb, ErrorRatio: probeEstimateErrorRatio,
			}, probeEstimateCap)
			if err != nil {
				t.Fatal(err)
			}
			estimate = &gas
		}
		evm := vm.NewEVM(block, sdb, ex.cfg, vm.Config{NoBaseFee: true})
		input := copyMsg(msg)
		if estimate != nil {
			input.GasLimit = *estimate
			reads = append(reads, row{name, append([]common.Address{}, reader.accounts...)})
		}
		result, err := core.ApplyMessage(evm, input, new(core.GasPool).AddGas(math.MaxUint64))
		if err != nil {
			t.Fatal(err)
		}
		if err := sdb.Error(); err != nil {
			t.Fatal(err)
		}
		if estimate == nil {
			reads = append(reads, row{name, reader.accounts})
		}
		outcome := probeResult(result, sdb, common.Hash{}, head)
		outcome.Estimate = estimate
		data.Cases = append(data.Cases, probeCase{name, makeProbeInput(msg, false), outcome})
	}
	for name, value := range map[string]any{"fixture": []probeDataset{data}, "go-reads": reads} {
		raw, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name+".json", append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
