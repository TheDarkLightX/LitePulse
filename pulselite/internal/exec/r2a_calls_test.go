package exec

import (
	"bytes"
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Use only recorded state. A candidate call enters the corpus when every
// read resolves and its ABI-shaped output is useful.
func addRecordedCalls(t *testing.T, dataset *probeDataset, runs map[string]probeRun, ex *Executor, memory probeMemory, receipts types.Receipts, block *types.Block) {
	t.Helper()
	if len(dataset.Transactions) <= probeTimedTx {
		return
	}
	parent := dataset.Parent
	base := probeRun{ex: ex, head: parent, root: parent.Root, memory: memory}
	caller := dataset.Transactions[probeTimedTx].Input.From
	address, err := abi.NewType("address", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := abi.NewType("address[]", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	word, err := abi.NewType("uint256", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	words, err := abi.NewType("uint256[]", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	tokenArgs := abi.Arguments{{Type: address}}
	quoteArgs := abi.Arguments{{Type: word}, {Type: addresses}}
	quoteOutput := abi.Arguments{{Type: words}}
	name := "token_balance"
	note := "no ERC-20 transfer participant yielded a positive balance with the recorded prestate"
	try := func(name string, to common.Address, calldata []byte, accepts func([]byte) bool) bool {
		p := base
		p.msg = callMsg(caller, to, calldata)
		out, _, err := p.run(false)
		if err != nil || out.Status != "success" || !accepts(out.Output) {
			return false
		}
		dataset.Cases = append(dataset.Cases, probeCase{name, makeProbeInput(p.msg, false), out})
		runs[name] = p
		return true
	}
	transfer := crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))
	balanceSelector := crypto.Keccak256([]byte("balanceOf(address)"))[:4]
token:
	for _, receipt := range receipts {
		for _, entry := range receipt.Logs {
			// ERC-20 Transfer has the signature and two indexed addresses.
			if len(entry.Topics) != 3 || entry.Topics[0] != transfer || len(entry.Data) != common.HashLength {
				continue
			}
			for _, topic := range entry.Topics[1:] {
				owner := common.BytesToAddress(topic.Bytes())
				if owner == (common.Address{}) {
					continue
				}
				encoded, err := tokenArgs.Pack(owner)
				if err != nil {
					t.Fatal(err)
				}
				if try(name, entry.Address, append(append([]byte(nil), balanceSelector...), encoded...), func(result []byte) bool {
					return len(result) == common.HashLength && new(big.Int).SetBytes(result).Sign() > 0
				}) {
					break token
				}
			}
		}
	}
	if p, ok := runs[name]; ok {
		// Keep the parent state and calldata. The child miner already has a
		// proof in that state, so both engines can test this block override.
		// Admit the control only if the referee observes no call change.
		author := block.Coinbase()
		p.coinbase = &author
		out, _, err := p.run(false)
		original := dataset.Cases[len(dataset.Cases)-1].Result
		if err == nil && reflect.DeepEqual(original, out) {
			input := makeProbeInput(p.msg, false)
			input.Coinbase = &author
			control := "token_balance_coinbase_control"
			dataset.Cases = append(dataset.Cases, probeCase{control, input, out})
			runs[control] = p
		}
	} else {
		dataset.Unavailable[name] = note
	}

	// Standard Router02 swap selectors are keyed by the position of the
	// dynamic path and the source of the input amount in their Solidity ABI.
	type swapShape struct {
		signature string
		path      int
		value     bool
	}
	shapes := []swapShape{
		{"swapExactTokensForTokens(uint256,uint256,address[],address,uint256)", 2, false},
		{"swapExactTokensForETH(uint256,uint256,address[],address,uint256)", 2, false},
		{"swapTokensForExactTokens(uint256,uint256,address[],address,uint256)", 2, false},
		{"swapTokensForExactETH(uint256,uint256,address[],address,uint256)", 2, false},
		{"swapExactETHForTokens(uint256,address[],address,uint256)", 1, true},
		{"swapETHForExactTokens(uint256,address[],address,uint256)", 1, true},
		{"swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)", 2, false},
		{"swapExactETHForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)", 1, true},
		{"swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)", 2, false},
	}
	name = "router_quote"
	selector := crypto.Keccak256([]byte("getAmountsOut(uint256,address[])"))[:4]
	for _, tx := range block.Transactions() {
		if tx.To() == nil || len(tx.Data()) < 4+common.HashLength {
			continue
		}
		data := tx.Data()[4:]
		for _, shape := range shapes {
			if !bytes.Equal(tx.Data()[:4], crypto.Keccak256([]byte(shape.signature))[:4]) {
				continue
			}
			path := probeSwapPath(data, shape.path)
			// The frozen rule calls two distinct pairs through three tokens.
			if len(path) < 3 || path[0] == path[2] {
				continue
			}
			amount := new(big.Int).SetBytes(data[:common.HashLength])
			if shape.value {
				amount = tx.Value()
			}
			if amount.Sign() == 0 {
				continue
			}
			encoded, err := quoteArgs.Pack(amount, path[:3])
			if err != nil {
				t.Fatal(err)
			}
			if try(name, *tx.To(), append(append([]byte(nil), selector...), encoded...), func(result []byte) bool {
				decoded, err := quoteOutput.Unpack(result)
				if err != nil {
					return false
				}
				amounts := decoded[0].([]*big.Int)
				return len(amounts) == 3 && amounts[0].Cmp(amount) == 0 &&
					amounts[1].Sign() > 0 && amounts[2].Sign() > 0
			}) {
				return
			}
		}
	}
	dataset.Unavailable[name] = fmt.Sprintf("no two-pair Router02 call resolved from the recorded transactions and parent witness at block %d", block.NumberU64())
}

func probeSwapPath(data []byte, index int) []common.Address {
	abiWord := func(offset int) ([]byte, bool) {
		if offset < 0 || offset > len(data)-common.HashLength {
			return nil, false
		}
		return data[offset : offset+common.HashLength], true
	}
	entry, ok := abiWord(index * common.HashLength)
	if !ok {
		return nil
	}
	offset := new(big.Int).SetBytes(entry)
	if !offset.IsInt64() || offset.Int64() > int64(len(data)) {
		return nil
	}
	start := int(offset.Int64())
	entry, ok = abiWord(start)
	if !ok {
		return nil
	}
	size := new(big.Int).SetBytes(entry)
	start += common.HashLength
	if !size.IsInt64() || size.Int64() > int64((len(data)-start)/common.HashLength) {
		return nil
	}
	path := make([]common.Address, 0, size.Int64())
	for i := 0; i < int(size.Int64()); i++ {
		entry, _ := abiWord(start + i*common.HashLength)
		path = append(path, common.BytesToAddress(entry))
	}
	return path
}
