package exec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

var (
	headsDAI       = common.HexToAddress("0x6b175474e89094c44da98b954eedeac495271d0f")
	headsDAIHolder = common.HexToAddress("0xae8429918fdbf9a5867e3243697637dc56aa76a1")
	headsWBTC      = common.HexToAddress("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599")
	headsWPLS      = common.HexToAddress("0xa1077a294dde1b09bb078844df40758a5d0f9a27")
	headsUSDT      = common.HexToAddress("0xdac17f958d2ee523a2206206994597c13d831ec7")
	headsRouter    = common.HexToAddress("0x165c3410fc91ef562c50559f7d2289febed552d9")
	headsFactory   = common.HexToAddress("0x29ea7545def87022badc76323f373ea1e707c523")
	headsPairInit  = common.HexToHash("0x5dff1ac2d132f5ac2841294c6e9fc0ebafae8d447fac7996ef21c21112f411f1")
	headsPairs     = [2]common.Address{
		common.HexToAddress("0xe0e1f83a1c64cf65c1a86d7f3445fc4f58f7dcbf"),
		common.HexToAddress("0x3b5b365d99724c4a3b62ac1d86858b4b91ac760b"),
	}
)

const (
	// The ERC-20 balance mapping slots below match recorded reads of these contracts.
	headsWBTCBalances = 0
	headsDAIBalances  = 2
	headsPairFactory  = 5
	// The witness contains the packed reserves at this storage slot in both pairs.
	headsPairReserves = 8
	// Go fixture budgets leave headroom for every signed two-pair swap and eth_call.
	headsBlockGas = 30_000_000
	headsCallGas  = 1_000_000
)

type headsReader struct {
	state.Reader
	keys map[string]struct{}
}

func (r headsReader) Account(address common.Address) (*types.StateAccount, error) {
	r.keys[fmt.Sprintf("account:0x%x", address[:])] = struct{}{}
	return r.Reader.Account(address)
}

func (r headsReader) Storage(address common.Address, slot common.Hash) (common.Hash, error) {
	r.keys[fmt.Sprintf("storage:0x%x:0x%x", address[:], slot[:])] = struct{}{}
	return r.Reader.Storage(address, slot)
}

func (r headsReader) Code(address common.Address, hash common.Hash) ([]byte, error) {
	r.keys["code:"+hash.Hex()] = struct{}{}
	return r.Reader.Code(address, hash)
}

func (r headsReader) CodeSize(address common.Address, hash common.Hash) (int, error) {
	r.keys["code:"+hash.Hex()] = struct{}{}
	return r.Reader.CodeSize(address, hash)
}

type headsCall struct {
	Outcome probeOutcome `json:"outcome"`
	Keys    []string     `json:"keys"`
}

type headsSample struct {
	Number   uint64                       `json:"number"`
	Hash     common.Hash                  `json:"hash"`
	Parent   common.Hash                  `json:"parent_hash"`
	Root     common.Hash                  `json:"state_root"`
	Coinbase common.Address               `json:"coinbase"`
	Receipts types.Receipts               `json:"receipts"`
	Calls    map[string]headsCall         `json:"calls"`
	Reserves [len(headsPairs)]common.Hash `json:"packed_reserves"`
}

type headsAvailability struct {
	Case        string           `json:"case"`
	Target      common.Address   `json:"target"`
	Data        hexutil.Bytes    `json:"data"`
	RuntimeHash *common.Hash     `json:"target_runtime_hash"`
	Pairs       []common.Address `json:"pairs"`
	Missing     []common.Address `json:"missing_runtime_at"`
}

func headsCalldata(t *testing.T, signature string, types []string, values ...any) []byte {
	t.Helper()
	args := make(abi.Arguments, len(types))
	for i, name := range types {
		typ, err := abi.NewType(name, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		args[i].Type = typ
	}
	data, err := args.Pack(values...)
	if err != nil {
		t.Fatal(err)
	}
	selector := crypto.Keccak256([]byte(signature))[:4]
	return append(selector, data...)
}

func headsPair(a, b common.Address) common.Address {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	salt := crypto.Keccak256Hash(a[:], b[:])
	return crypto.CreateAddress2(headsFactory, salt, headsPairInit[:])
}

func headsInventory(t *testing.T, path string, memory probeMemory, balanceData []byte) []headsAvailability {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var workload struct {
		Requests []struct {
			ID       string            `json:"case_id"`
			Phase    string            `json:"phase"`
			Scenario string            `json:"scenario"`
			Params   []json.RawMessage `json:"params"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(data, &workload); err != nil {
		t.Fatal(err)
	}
	runtimeHash := func(address common.Address) *common.Hash {
		acc := memory.accounts[address]
		if acc == nil {
			return nil
		}
		hash := common.BytesToHash(acc.CodeHash)
		if len(memory.codes[hash]) == 0 {
			return nil
		}
		return &hash
	}
	addressArray, err := abi.NewType("address[]", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	word, err := abi.NewType("uint256", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	args := abi.Arguments{{Type: word}, {Type: addressArray}}
	var inventory []headsAvailability
	for _, req := range workload.Requests {
		if req.Phase != "cold" || (req.Scenario != "token_balance" && req.Scenario != "router_quote") {
			continue
		}
		var call struct {
			To   common.Address
			Data hexutil.Bytes
		}
		if len(req.Params) == 0 || json.Unmarshal(req.Params[0], &call) != nil {
			t.Fatalf("invalid call params for %s", req.ID)
		}
		row := headsAvailability{Case: req.ID, Target: call.To, Data: call.Data,
			RuntimeHash: runtimeHash(call.To), Pairs: []common.Address{}, Missing: []common.Address{}}
		if row.RuntimeHash == nil {
			row.Missing = append(row.Missing, call.To)
		}
		if req.Scenario == "token_balance" && call.To == headsDAI && !bytes.Equal(call.Data, balanceData) {
			t.Fatalf("DAI call differs from frozen %s", req.ID)
		}
		if req.Scenario == "router_quote" {
			selector := crypto.Keccak256([]byte("getAmountsOut(uint256,address[])"))[:4]
			if call.To != headsRouter || !bytes.HasPrefix(call.Data, selector) {
				t.Fatalf("unexpected router or method for %s", req.ID)
			}
			values, err := args.Unpack(call.Data[len(selector):])
			if err != nil {
				t.Fatalf("decode %s: %v", req.ID, err)
			}
			path := values[1].([]common.Address)
			for i := 1; i < len(path); i++ {
				pair := headsPair(path[i-1], path[i])
				row.Pairs = append(row.Pairs, pair)
				if runtimeHash(pair) == nil {
					row.Missing = append(row.Missing, pair)
				}
			}
		}
		inventory = append(inventory, row)
	}
	return inventory
}

// TestR2cGeneratedHeads executes fixed calls against fresh readers of the generated
// heads. Contract runtimes and the starting pair reserves come from mainnet proofs.
func TestR2cGeneratedHeads(t *testing.T) {
	fixture, _ := loadBlockFixture(t)
	memory, err := newProbeMemory(fixture.Parent.Root, fixture.Parent.Number.Uint64(), fixture.Witness)
	if err != nil {
		t.Fatal(err)
	}
	// Public fixture key for a funded sender. The frozen DAI holder stays the same.
	key, err := crypto.ToECDSA(common.BigToHash(bigInt(1)).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sender := crypto.PubkeyToAddress(key.PublicKey)
	path := []common.Address{headsWBTC, headsWPLS, headsUSDT}
	for i, pair := range headsPairs {
		if got := headsPair(path[i], path[i+1]); got != pair {
			t.Fatalf("pair address from recorded router constants is %s, expected %s", got, pair)
		}
	}

	alloc := types.GenesisAlloc{sender: {Balance: new(big.Int).Mul(bigInt(100), bigInt(params.Ether))}}
	identities := make(map[common.Address]common.Hash)
	for _, address := range []common.Address{headsDAI, headsWBTC, headsWPLS, headsUSDT, headsRouter, headsPairs[0], headsPairs[1]} {
		account, err := memory.Account(address)
		if err != nil || account == nil {
			t.Fatalf("recorded account %s: %v", address, err)
		}
		hash := common.BytesToHash(account.CodeHash)
		code, err := memory.Code(address, hash)
		if err != nil || len(code) == 0 {
			t.Fatalf("recorded runtime %s: %v", address, err)
		}
		identities[address] = hash
		storage := make(map[common.Hash]common.Hash)
		for key, value := range memory.slots {
			if key.address == address {
				storage[key.slot] = value
			}
		}
		alloc[address] = types.Account{Code: code, Storage: storage, Balance: new(big.Int)}
	}
	// The amounts and author changes are fixtures. The transactions execute the
	// original contracts at their original addresses, including both pair swaps.
	seedBalance := func(token common.Address, owner common.Address, mappingSlot int64, amount *big.Int) {
		address := common.BytesToHash(owner[:])
		slot := common.BigToHash(bigInt(mappingSlot))
		alloc[token].Storage[crypto.Keccak256Hash(address[:], slot[:])] = common.BigToHash(amount)
	}
	seedBalance(headsDAI, headsDAIHolder, headsDAIBalances, bigInt(10))
	seedBalance(headsDAI, sender, headsDAIBalances, bigInt(100))
	// Derive input from 0.1% of the recorded WBTC reserve. The next swap doubles
	// this input to vary the observed state delta while retaining ample liquidity.
	reserveByteWidth := 14 // getReserves stores each reserve as uint112.
	reserveSlot := common.BigToHash(bigInt(headsPairReserves))
	packed := alloc[headsPairs[0]].Storage[reserveSlot]
	amount := new(big.Int).Div(new(big.Int).SetBytes(packed[common.HashLength-reserveByteWidth:]), bigInt(1_000))
	secondAmount := new(big.Int).Mul(amount, bigInt(2))
	seedBalance(headsWBTC, sender, headsWBTCBalances, new(big.Int).Add(amount, secondAmount))
	// The two pair contracts share runtime code and store their factory in slot 5.
	for _, pair := range headsPairs {
		alloc[pair].Storage[common.BigToHash(bigInt(headsPairFactory))] = common.BytesToHash(headsFactory[:])
	}

	cfg := testutil.Config()
	genesis := &core.Genesis{Config: cfg, Alloc: alloc, Difficulty: new(big.Int), BaseFee: bigInt(params.InitialBaseFee),
		GasLimit: headsBlockGas, Timestamp: fixture.Parent.Time}
	engine := beacon.New(ethash.NewFaker())
	type transition struct {
		swap   *big.Int
		credit *big.Int
	}
	// Alternate the operations so both unchanged and changed read values occur
	// in each call series, with two different actual swaps and two DAI credits.
	transitions := []transition{{swap: amount}, {credit: bigInt(1)}, {swap: secondAmount}, {credit: bigInt(2)}}
	chainDB, blocks, receipts := core.GenerateChainWithGenesis(genesis, engine, len(transitions), func(i int, block *core.BlockGen) {
		block.SetCoinbase(common.BigToAddress(bigInt(int64(i + 1 + 0x100))))
		add := func(address common.Address, data []byte) {
			tx, err := types.SignNewTx(key, types.LatestSigner(cfg), &types.DynamicFeeTx{
				ChainID: cfg.ChainID, Nonce: block.TxNonce(sender), GasTipCap: bigInt(params.GWei),
				GasFeeCap: new(big.Int).Add(block.BaseFee(), bigInt(params.GWei)), Gas: headsCallGas, To: &address, Data: data,
			})
			if err != nil {
				t.Fatal(err)
			}
			block.AddTx(tx)
		}
		if i == 0 {
			approval := headsCalldata(t, "approve(address,uint256)", []string{"address", "uint256"}, headsRouter, new(big.Int).Add(amount, secondAmount))
			add(headsWBTC, approval)
		}
		if swap := transitions[i].swap; swap != nil {
			// The deadline equals the block timestamp so it passes Router02's deadline check.
			deadline := new(big.Int).SetUint64(block.Timestamp())
			calldata := headsCalldata(t, "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)",
				[]string{"uint256", "uint256", "address[]", "address", "uint256"}, swap, bigInt(1), path, sender, deadline)
			add(headsRouter, calldata)
		}
		if credit := transitions[i].credit; credit != nil {
			add(headsDAI, headsCalldata(t, "transfer(address,uint256)", []string{"address", "uint256"}, headsDAIHolder, credit))
		}
	})
	defer chainDB.Close()
	trieDB := triedb.NewDatabase(chainDB, triedb.HashDefaults)
	defer trieDB.Close()
	stateDB := state.NewDatabase(trieDB, nil)
	executor, localChain := newExecutor(t, cfg, &verified.Replay{})
	chainContext := executor.NewChainContext(nil)
	balanceData := headsCalldata(t, "balanceOf(address)", []string{"address"}, headsDAIHolder)
	quoteData := headsCalldata(t, "getAmountsOut(uint256,address[])", []string{"uint256", "address[]"}, amount, path)
	call := func(head *types.Header, target common.Address, calldata []byte) headsCall {
		reader, err := stateDB.Reader(head.Root)
		if err != nil {
			t.Fatal(err)
		}
		observed := headsReader{reader, make(map[string]struct{})}
		sdb, err := state.NewWithReader(head.Root, stateDB, observed)
		if err != nil {
			t.Fatal(err)
		}
		blockContext := core.NewEVMBlockContext(head, chainContext, &head.Coinbase)
		evm := vm.NewEVM(blockContext, sdb, cfg, vm.Config{NoBaseFee: true})
		var caller common.Address // The frozen request omits `from`.
		result, err := core.ApplyMessage(evm, callMsg(caller, target, calldata), new(core.GasPool).AddGas(headsCallGas))
		if err != nil || sdb.Error() != nil {
			t.Fatalf("%s at head %s: execution %v, state %v", target, head.Number, err, sdb.Error())
		}
		out := headsCall{Outcome: probeResult(result, sdb, common.Hash{}, head)}
		for key := range observed.keys {
			out.Keys = append(out.Keys, key)
		}
		slices.Sort(out.Keys)
		return out
	}

	heads := append([]*types.Block{genesis.ToBlock()}, blocks...)
	samples := make([]headsSample, 0, len(heads))
	for i, block := range heads {
		head := block.Header()
		localChain.AddHeader(head)
		row := headsSample{Number: head.Number.Uint64(), Hash: head.Hash(), Parent: head.ParentHash,
			Root: head.Root, Coinbase: head.Coinbase, Calls: map[string]headsCall{
				"token_balance": call(head, headsDAI, balanceData),
				"router_quote":  call(head, headsRouter, quoteData),
			}}
		reader, err := stateDB.Reader(head.Root)
		if err != nil {
			t.Fatal(err)
		}
		for j, pair := range headsPairs {
			row.Reserves[j], err = reader.Storage(pair, reserveSlot)
			if err != nil {
				t.Fatal(err)
			}
		}
		if i > 0 {
			row.Receipts = receipts[i-1]
		}
		samples = append(samples, row)
	}
	if destination := os.Getenv("LITEPULSE_HEADS_OUT"); destination != "" {
		result := map[string]any{"generated": true, "recorded_code_proof_root": fixture.Parent.Root,
			"recorded_code_proof_block": fixture.Parent.Number.Uint64(), "recorded_runtime_hashes": identities,
			"route": path, "pairs": headsPairs, "quote_data": hexutil.Bytes(quoteData), "token_data": hexutil.Bytes(balanceData),
			"heads": samples, "frozen_workload_inventory": headsInventory(t, os.Getenv("LITEPULSE_HEADS_WORKLOAD"), memory, balanceData)}
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(destination, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The fixture must create real state changes before read-set comparisons are meaningful.
	for i, row := range samples {
		for name, call := range row.Calls {
			if call.Outcome.Status != "success" || len(call.Keys) == 0 {
				t.Errorf("head %d %s failed: %+v", i, name, call.Outcome)
			}
		}
		for n, receipt := range row.Receipts {
			if receipt.Status != types.ReceiptStatusSuccessful {
				t.Errorf("head %d transaction %d (%s) failed", i, n, receipt.TxHash)
			}
		}
		if i > 0 && transitions[i-1].swap != nil {
			previous := samples[i-1].Reserves
			if row.Reserves[0] == previous[0] || row.Reserves[1] == previous[1] {
				t.Errorf("head %d did not change both pair reserves", i)
			}
		}
	}
}
