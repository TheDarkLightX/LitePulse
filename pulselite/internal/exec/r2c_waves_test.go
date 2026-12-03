package exec

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/gasestimator"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/pulsechainlite/pulselite/internal/proof"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

type waveKey struct {
	Kind    string         `json:"kind"`
	Address common.Address `json:"address"`
	Hash    common.Hash    `json:"hash"` // slot preimage, or code content hash
}

func waveAccount(addr common.Address) waveKey {
	return waveKey{Kind: "account", Address: addr}
}

func waveCode(hash common.Hash) waveKey {
	return waveKey{Kind: "code", Hash: hash}
}

type waveAnswer struct {
	account *types.StateAccount
	slot    common.Hash
	code    []byte
	size    int
	err     error
}

// waveOracle opens authenticated trie paths at the case's exact root. Reader
// passes receive only the answers in their own held set.
type waveOracle struct {
	db     *state.CachingDB
	root   common.Hash
	reader state.Reader
	proofs map[waveKey]waveAnswer
}

func newWaveOracle(db *state.CachingDB, root common.Hash) (*waveOracle, error) {
	r, err := db.Reader(root)
	return &waveOracle{db: db, root: root, reader: r, proofs: make(map[waveKey]waveAnswer)}, err
}

func waveProofSize(tr state.Trie, root common.Hash, path []byte) (int, error) {
	if root == types.EmptyRootHash {
		return 0, nil
	}
	p := memorydb.New()
	if err := tr.Prove(path, p); err != nil {
		return 0, err
	}
	if _, err := trie.VerifyProof(root, path, p); err != nil {
		return 0, err
	}
	it := p.NewIterator(nil, nil)
	defer it.Release()
	size := 0
	for it.Next() {
		size += len(it.Value())
	}
	return size, it.Error()
}

func (o *waveOracle) answer(k waveKey) waveAnswer {
	if answer, known := o.proofs[k]; known {
		return answer
	}
	a := waveAnswer{}
	switch k.Kind {
	case "account":
		a.account, a.err = o.reader.Account(k.Address)
		if a.err == nil {
			var tr state.Trie
			tr, a.err = o.db.OpenTrie(o.root)
			if a.err == nil {
				a.size, a.err = waveProofSize(tr, o.root, crypto.Keccak256(k.Address.Bytes()))
			}
		}
	case "slot":
		owner := o.answer(waveAccount(k.Address))
		if owner.err != nil {
			a.err = owner.err
		} else if owner.account != nil && owner.account.Root != types.EmptyRootHash {
			a.slot, a.err = o.reader.Storage(k.Address, k.Hash)
			if a.err == nil {
				var tr state.Trie
				tr, a.err = o.db.OpenStorageTrie(o.root, k.Address, owner.account.Root, nil)
				if a.err == nil {
					a.size, a.err = waveProofSize(tr, owner.account.Root, crypto.Keccak256(k.Hash.Bytes()))
				}
			}
		}
	case "code":
		a.code, a.err = o.reader.Code(common.Address{}, k.Hash)
		if a.err == nil {
			a.err = proof.VerifyCode(k.Hash, a.code)
			a.size = len(a.code)
		}
	default:
		panic("unknown wave key kind")
	}
	o.proofs[k] = a
	return a
}

type waveStop struct{ key waveKey }

// An absent pass does not inspect the oracle. A complete pass contacts it for
// every new key, producing the true demand set outside all discovery policies.
type waveReader struct {
	oracle *waveOracle
	held   map[waveKey]waveAnswer
	mode   string
	reads  []waveKey
	seen   map[waveKey]bool
	misses []waveKey
}

func (r *waveReader) read(k waveKey) waveAnswer {
	if !r.seen[k] {
		r.seen[k] = true
		r.reads = append(r.reads, k)
		if _, ok := r.held[k]; !ok && r.mode != "complete" {
			r.misses = append(r.misses, k)
		}
	}
	if r.mode == "complete" {
		return r.oracle.answer(k)
	}
	if answer, ok := r.held[k]; ok {
		return answer
	}
	if r.mode == "stop" {
		panic(waveStop{k})
	}
	return waveAnswer{}
}

func (r *waveReader) Account(addr common.Address) (*types.StateAccount, error) {
	a := r.read(waveAccount(addr))
	if a.account == nil {
		return nil, a.err
	}
	return a.account.Copy(), a.err
}

func (r *waveReader) Storage(addr common.Address, slot common.Hash) (common.Hash, error) {
	key := waveAccount(addr)
	account := r.read(key)
	_, held := r.held[key]
	if account.err != nil || ((held || r.mode == "complete") && (account.account == nil || account.account.Root == types.EmptyRootHash)) {
		return common.Hash{}, account.err
	}
	a := r.read(waveKey{Kind: "slot", Address: addr, Hash: slot})
	return a.slot, a.err
}

func (r *waveReader) Code(_ common.Address, hash common.Hash) ([]byte, error) {
	a := r.read(waveCode(hash))
	return a.code, a.err
}

func (r *waveReader) CodeSize(addr common.Address, hash common.Hash) (int, error) {
	code, err := r.Code(addr, hash)
	return len(code), err
}

type waveCase struct {
	name, stratum string
	probe         probeRun
	oracle        *waveOracle
	want          probeOutcome
	tx            *types.Transaction
	index         int
}

func (c waveCase) pass(r *waveReader) (out probeOutcome, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if _, stopped := recovered.(waveStop); !stopped {
				panic(recovered)
			}
		}
	}()
	p := c.probe
	sdb, err := state.NewWithReader(c.oracle.root, c.oracle.db, r)
	if err != nil {
		return out, err
	}
	cc := p.ex.NewChainContext(nil)
	block := core.NewEVMBlockContext(p.head, cc, p.coinbase)
	var missingHeader *uint64
	getHash := block.GetHash
	block.GetHash = func(number uint64) common.Hash {
		hash := getHash(number)
		if hash == (common.Hash{}) {
			missingHeader = &number
		}
		return hash
	}
	evm := vm.NewEVM(block, sdb, p.ex.cfg, vm.Config{NoBaseFee: c.tx == nil})
	gp := new(core.GasPool).AddGas(math.MaxUint64)
	hash := common.Hash{}
	if c.tx != nil {
		hash = c.tx.Hash()
	}
	sdb.SetTxContext(hash, c.index)
	msg := copyMsg(p.msg)
	var estimate *uint64
	if p.estimate {
		options := &gasestimator.Options{Config: p.ex.cfg, Chain: cc, Header: p.head, State: sdb, ErrorRatio: probeEstimateErrorRatio}
		gas, _, e := gasestimator.Estimate(context.Background(), msg, options, probeEstimateCap)
		if e != nil {
			return out, e
		}
		// The frozen result includes outcome at the returned gas limit.
		msg.GasLimit = gas
		estimate = &gas
	}
	result, err := core.ApplyMessage(evm, msg, gp)
	if missingHeader != nil {
		return out, fmt.Errorf("unavailable ancestor header %d", *missingHeader)
	}
	if serr := sdb.Error(); serr != nil {
		return out, serr
	}
	if err != nil {
		return out, err
	}
	out = probeResult(result, sdb, hash, p.head)
	out.Estimate = estimate
	return out, nil
}

type waveFetch struct {
	waveKey
	Bytes *int   `json:"bytes"`
	Error string `json:"error,omitempty"`
}

type waveBatch struct {
	Phase string      `json:"phase"`
	Keys  []waveFetch `json:"keys"`
}

type waveStep struct {
	Misses []waveKey   `json:"misses"`
	Waves  []waveBatch `json:"waves"`
}

type wavePolicy struct {
	Name    string     `json:"policy"`
	Passes  int        `json:"passes"`
	Steps   []waveStep `json:"steps"`
	Outcome string     `json:"outcome"`
	Error   string     `json:"error,omitempty"`
}

type waveRecord struct {
	Name    string       `json:"case"`
	Stratum string       `json:"stratum"`
	Root    common.Hash  `json:"pre_root"`
	Tx      common.Hash  `json:"tx_hash"`
	Want    probeOutcome `json:"true_outcome"`
	Reads   []waveFetch  `json:"true_reads"`
	Arms    []wavePolicy `json:"policies"`
}

func (o *waveOracle) fetch(keys []waveKey, phase string, step *waveStep, held map[waveKey]waveAnswer) bool {
	if len(keys) == 0 {
		return true
	}
	batch := waveBatch{Phase: phase}
	ok := true
	for _, key := range keys {
		a := o.answer(key)
		f := waveFetch{waveKey: key, Bytes: &a.size}
		if a.err != nil {
			f.Bytes, f.Error = nil, a.err.Error()
			ok = false
		}
		batch.Keys = append(batch.Keys, f)
	}
	step.Waves = append(step.Waves, batch)
	if ok {
		for _, key := range keys {
			held[key] = o.answer(key)
		}
	}
	return ok
}

func waveSort(keys []waveKey) {
	slices.SortFunc(keys, func(a, b waveKey) int {
		if d := strings.Compare(a.Kind, b.Kind); d != 0 {
			return d
		}
		if d := strings.Compare(string(a.Address[:]), string(b.Address[:])); d != 0 {
			return d
		}
		return strings.Compare(string(a.Hash[:]), string(b.Hash[:]))
	})
}

// The incumbent groups slots by owner in EIP-1186 chunks of 64 and makes
// one fresh account request for each chunk before sending that chunk's slots.
const incumbentSlotsPerProof = 64

func (o *waveOracle) fetchRound(policy string, step *waveStep, held map[waveKey]waveAnswer) bool {
	var accounts, slots, codes []waveKey
	owners := make(map[waveKey]int)
	for _, k := range step.Misses {
		switch k.Kind {
		case "account":
			accounts = append(accounts, k)
			owners[k] += 0
		case "slot":
			slots = append(slots, k)
			owners[waveAccount(k.Address)]++
		case "code":
			codes = append(codes, k)
		}
	}
	waveSort(slots)
	var proved []waveKey
	if policy == "absent-rounds-incumbent-sequence" {
		for owner, count := range owners {
			for range max(1, (count+incumbentSlotsPerProof-1)/incumbentSlotsPerProof) {
				proved = append(proved, owner)
			}
		}
		waveSort(proved)
		if !o.fetch(proved, "account", step, held) {
			return false
		}
		slots = slices.DeleteFunc(slots, func(k waveKey) bool {
			a := held[waveAccount(k.Address)].account
			if a == nil || a.Root == types.EmptyRootHash {
				held[k] = waveAnswer{} // the authenticated account already proves zero
				return true
			}
			return false
		})
		if !o.fetch(slots, "slot", step, held) {
			return false
		}
	} else {
		proved = accounts
		ready := append(slices.Clone(accounts), slots...)
		ready = append(ready, codes...)
		waveSort(ready)
		if !o.fetch(ready, "ready", step, held) {
			return false
		}
		codes = nil // already sent with the ready keys
	}
	// Co-fetch code advertised by verified account answers. Code with an
	// address-independent content hash is requested only once per wave.
	seen := make(map[waveKey]bool)
	for _, k := range codes {
		seen[k] = true
	}
	for _, owner := range proved {
		if a := held[owner].account; a != nil {
			hash := common.BytesToHash(a.CodeHash)
			k := waveCode(hash)
			if _, heldCode := held[k]; !heldCode && !seen[k] && hash != types.EmptyCodeHash && hash != (common.Hash{}) {
				seen[k] = true
				codes = append(codes, k)
			}
		}
	}
	waveSort(codes)
	return o.fetch(codes, "code", step, held)
}

func (c waveCase) policy(name string, reads []waveKey) wavePolicy {
	p := wavePolicy{Name: name}
	held := make(map[waveKey]waveAnswer)
	mode := "absent"
	switch name {
	case "one-at-a-time":
		mode = "stop"
	case "oracle-cold-code", "oracle-held-code":
		var stateKeys, codeKeys []waveKey
		for _, key := range reads {
			if key.Kind == "code" {
				codeKeys = append(codeKeys, key)
				if name == "oracle-held-code" {
					held[key] = c.oracle.answer(key)
				}
			} else {
				stateKeys = append(stateKeys, key)
			}
		}
		step := waveStep{}
		ok := c.oracle.fetch(stateKeys, "state", &step, held)
		if ok && name == "oracle-cold-code" {
			ok = c.oracle.fetch(codeKeys, "code", &step, held)
		}
		p.Steps = append(p.Steps, step)
		if !ok {
			p.Outcome = "witness_refusal"
			return p
		}
	}
	for {
		reader := &waveReader{oracle: c.oracle, held: held, mode: mode, seen: make(map[waveKey]bool)}
		out, err := c.pass(reader)
		p.Passes++
		step := waveStep{Misses: reader.misses}
		if len(step.Misses) == 0 {
			p.Outcome = "equal"
			if err != nil || !reflect.DeepEqual(out, c.want) {
				p.Outcome = "difference"
				p.Error = fmt.Sprintf("expected %+v, got %+v (%v)", c.want, out, err)
			} else if !slices.Equal(reader.reads, reads) {
				p.Outcome = "difference"
				p.Error = "completed replay read order differs from complete prestate"
			}
			return p
		}
		if name == "oracle-cold-code" || name == "oracle-held-code" {
			p.Outcome = "difference"
			p.Error = fmt.Sprintf("oracle missed %+v", step.Misses)
			p.Steps = append(p.Steps, step)
			return p
		}
		var ok bool
		if mode == "stop" {
			ok = c.oracle.fetch(step.Misses, "one", &step, held)
		} else {
			ok = c.oracle.fetchRound(name, &step, held)
		}
		p.Steps = append(p.Steps, step)
		if !ok {
			p.Outcome = "witness_refusal"
			return p
		}
		// Every continuing round fetches a previously missing key. This
		// rules out a loop that repeats the same cache state.
		for _, key := range step.Misses {
			if _, exists := held[key]; !exists {
				p.Outcome = "difference"
				p.Error = fmt.Sprintf("round did not resolve %+v", key)
				return p
			}
		}
	}
}

func (c waveCase) run(t *testing.T) waveRecord {
	t.Helper()
	r := &waveReader{oracle: c.oracle, mode: "complete", seen: make(map[waveKey]bool)}
	out, err := c.pass(r)
	if err != nil || !reflect.DeepEqual(out, c.want) {
		t.Fatalf("%s complete prestate %s: expected %+v got %+v (%v)", c.name, c.oracle.root, c.want, out, err)
	}
	record := waveRecord{Name: c.name, Stratum: c.stratum, Root: c.oracle.root, Want: c.want}
	if c.tx != nil {
		record.Tx = c.tx.Hash()
	}
	for _, key := range r.reads {
		a := c.oracle.answer(key)
		if a.err != nil {
			t.Fatalf("%s: %v", c.name, a.err)
		}
		record.Reads = append(record.Reads, waveFetch{waveKey: key, Bytes: &a.size})
	}
	for _, name := range []string{"one-at-a-time", "absent-rounds-incumbent-sequence", "absent-rounds-batched", "oracle-cold-code", "oracle-held-code"} {
		record.Arms = append(record.Arms, c.policy(name, r.reads))
	}
	return record
}

func waveDatabase(t *testing.T, fixture *verified.Fixture) *state.CachingDB {
	t.Helper()
	disk := rawdb.NewMemoryDatabase()
	for _, acc := range fixture.Accounts {
		for _, n := range acc.AccountProof {
			rawdb.WriteLegacyTrieNode(disk, crypto.Keccak256Hash(n), n)
		}
	}
	for _, slot := range fixture.Slots {
		for _, n := range slot.Proof {
			rawdb.WriteLegacyTrieNode(disk, crypto.Keccak256Hash(n), n)
		}
	}
	for key, code := range fixture.Codes {
		if len(code) == 0 {
			continue
		}
		account, ok := fixture.Accounts[key]
		if !ok {
			t.Fatalf("code without account: %s", key)
		}
		if err := proof.VerifyCode(account.CodeHash, code); err != nil {
			t.Fatal(err)
		}
		rawdb.WriteCode(disk, account.CodeHash, code)
	}
	return state.NewDatabase(triedb.NewDatabase(disk, triedb.HashDefaults), nil)
}

func waveCases(t *testing.T) ([]waveCase, map[string]string) {
	t.Helper()
	generated, genRuns := generatedProbe(t)
	recorded, recRuns := recordedProbe(t)
	var cases []waveCase
	for _, source := range []struct {
		data probeDataset
		runs map[string]probeRun
	}{
		{generated, genRuns}, {recorded, recRuns},
	} {
		db := waveDatabase(t, source.data.Witness)
		for _, item := range source.data.Cases {
			p := source.runs[item.Name]
			o, err := newWaveOracle(db, p.root)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, waveCase{name: item.Name, stratum: "frozen-scenario", probe: p, oracle: o, want: item.Result})
		}
	}

	f, block := loadBlockFixture(t)
	db := waveDatabase(t, f.Witness)
	p := recRuns["tx_"+strconv.Itoa(probeTimedTx)]
	if !p.ex.cfg.IsShanghai(p.head.Number, p.head.Time) || block.BeaconRoot() != nil || p.ex.cfg.IsPrague(p.head.Number, p.head.Time) {
		t.Fatal("recorded prefix replay requires Shanghai without pre-transaction system writes")
	}
	cc := p.ex.NewChainContext(nil)
	set := core.NewEVMBlockContext(p.head, cc, nil)
	signer := types.MakeSigner(p.ex.cfg, p.head.Number, p.head.Time)
	gp := new(core.GasPool).AddGas(p.head.GasLimit)
	var used uint64
	root := f.Parent.Root
	for i, tx := range block.Transactions() {
		item := recorded.Transactions[i]
		msg, err := core.TransactionToMessage(tx, signer, p.head.BaseFee)
		if err != nil {
			t.Fatal(err)
		}
		// The fixture's 21,000-gas transactions are its plain transfers.
		if item.Result.Gas > params.TxGas {
			o, err := newWaveOracle(db, root)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, waveCase{name: item.Name, stratum: "recorded-contract-transaction", probe: probeRun{ex: p.ex, head: p.head, msg: msg}, oracle: o, want: item.Result, tx: tx, index: i})
		}
		sdb, err := state.New(root, db)
		if err != nil {
			t.Fatal(err)
		}
		sdb.SetTxContext(tx.Hash(), i)
		evm := vm.NewEVM(set, sdb, p.ex.cfg, vm.Config{})
		receipt, err := core.ApplyTransactionWithEVM(copyMsg(msg), gp, sdb, p.head.Number, block.Hash(), p.head.Time, tx, &used, evm)
		if err != nil || receipt.GasUsed != item.Result.Gas || sdb.Error() != nil {
			t.Fatalf("%s prefix application: %v, %v", item.Name, err, sdb.Error())
		}
		if i == len(block.Transactions())-1 {
			p.ex.engine.Finalize(cc, p.head, sdb, block.Body())
		}
		root, err = sdb.Commit(p.head.Number.Uint64(), p.ex.cfg.IsEIP158(p.head.Number), false)
		if err != nil {
			t.Fatalf("%s prefix commit: %v", item.Name, err)
		}
		if err := db.TrieDB().Commit(root, false); err != nil {
			t.Fatalf("%s prefix persistence: %v", item.Name, err)
		}
	}
	if root != p.head.Root || used != p.head.GasUsed {
		t.Fatalf("reconstructed block root/gas mismatch: %s/%d vs %s/%d", root, used, p.head.Root, p.head.GasUsed)
	}
	return cases, recorded.Unavailable
}

func TestR2CReadWaves(t *testing.T) {
	path := os.Getenv("LP_READ_WAVES_OUT")
	if path == "" {
		t.Skip("set LP_READ_WAVES_OUT to collect offline witness evidence")
	}
	cases, unavailable := waveCases(t)
	results := struct {
		Cases       []waveRecord      `json:"cases"`
		Unavailable map[string]string `json:"unavailable"`
	}{Unavailable: unavailable}
	for _, c := range cases {
		t.Logf("replay %s at %s", c.name, c.oracle.root)
		results.Cases = append(results.Cases, c.run(t))
	}
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := json.NewEncoder(out).Encode(results); err != nil {
		t.Fatal(err)
	}
	if err := out.Sync(); err != nil {
		t.Fatal(err)
	}
}
