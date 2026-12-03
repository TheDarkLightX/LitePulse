package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/pulsechainlite/pulselite/internal/proof"
	"github.com/pulsechainlite/pulselite/internal/testutil"
	"github.com/pulsechainlite/pulselite/internal/verified"
)

// Match the live capture's four adjacent transitions and eight keys of each
// kind. Their identities come from transactions and fixture contracts.
const generatedTransitions = 4
const generatedKeysPerKind = 8

type proofOrder struct {
	byHash map[common.Hash]hexutil.Bytes
	used   []hexutil.Bytes
}

func (order *proofOrder) Has(key []byte) (bool, error) {
	_, found := order.byHash[common.BytesToHash(key)]
	return found, nil
}

func (order *proofOrder) Get(key []byte) ([]byte, error) {
	node, found := order.byHash[common.BytesToHash(key)]
	if found {
		order.used = append(order.used, node)
	}
	return node, nil
}

// testutil's backend exports proof nodes in digest order. Record the nodes Go
// needs in traversal order for the ordered Rust proof reader.
func orderedGeneratedProof(t *testing.T, root common.Hash, key []byte, nodes []hexutil.Bytes) []hexutil.Bytes {
	t.Helper()
	order := proofOrder{byHash: make(map[common.Hash]hexutil.Bytes), used: make([]hexutil.Bytes, 0, len(nodes))}
	if root == types.EmptyRootHash {
		if len(nodes) != 0 {
			t.Fatal("empty trie supplied nodes")
		}
		return order.used
	}
	for _, node := range nodes {
		order.byHash[crypto.Keccak256Hash(node)] = node
	}
	if _, err := trie.VerifyProof(root, crypto.Keccak256(key), &order); err != nil {
		t.Fatal(err)
	}
	return order.used
}

func generatedProbeKeys(c *testutil.Chain) []probeEntry {
	accounts := []common.Address{c.Sender, c.Store, c.Destruct}
	seenAccounts := map[common.Address]bool{c.Sender: true, c.Store: true, c.Destruct: true}
	// Destruct's first populated genesis slot exercises an absent account and
	// empty storage after the fixture's self-destruct transaction.
	firstSlot := common.Hash{common.HashLength - 1: 1}
	slots := []probeEntry{{Address: c.Destruct, Slot: &firstSlot}}
	seenSlots := make(map[common.Hash]bool)
	for _, block := range c.Blocks {
		for _, tx := range block.Transactions() {
			recipient := tx.To()
			if recipient == nil {
				continue
			}
			if len(accounts) < generatedKeysPerKind && !seenAccounts[*recipient] {
				accounts = append(accounts, *recipient)
				seenAccounts[*recipient] = true
			}
			data := tx.Data()
			if *recipient == c.Store && len(slots) < generatedKeysPerKind && len(data) == common.HashLength*2 {
				// This fixture contract's 2-word call stores the second word at the first.
				slot := common.BytesToHash(data[:common.HashLength])
				if !seenSlots[slot] {
					slots = append(slots, probeEntry{Address: c.Store, Slot: &slot})
					seenSlots[slot] = true
				}
			}
		}
	}
	entries := make([]probeEntry, 0, len(accounts)+len(slots))
	for index, address := range accounts {
		entries = append(entries, probeEntry{ID: fmt.Sprintf("account-%d", index), Address: address})
	}
	for index, entry := range slots {
		entry.ID = fmt.Sprintf("storage-%d", index)
		entries = append(entries, entry)
	}
	return entries
}

func TestGenerateCacheProbe(t *testing.T) {
	out := os.Getenv("LITEPULSE_CACHE_GENERATED")
	if out == "" {
		t.Skip("set LITEPULSE_CACHE_GENERATED to write the generated carry fixture")
	}
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	c := testutil.NewChain(generatedTransitions)
	t.Cleanup(func() { c.DB.Close() })
	t.Cleanup(func() { c.TrieDB.Close() })
	backend := testutil.Backend{C: c}
	keys := generatedProbeKeys(c)
	if len(keys) != 2*generatedKeysPerKind {
		t.Fatal("generated fixture did not supply its key cohort")
	}
	blocks := append([]*types.Block{c.Genesis}, c.Blocks...)
	type head struct {
		Header  map[string]any `json:"header"`
		Entries []probeEntry   `json:"entries"`
	}
	heads := make([]head, 0, len(blocks))
	for _, block := range blocks {
		at := verified.BlockRef{Hash: block.Hash(), Number: block.NumberU64()}
		entry := head{Header: map[string]any{
			"stateRoot": block.Root(), "hash": block.Hash(), "parentHash": block.ParentHash(),
			"number": hexutil.EncodeUint64(block.NumberU64()),
		}}
		for _, key := range keys {
			request := verified.ProofRequest{Address: key.Address}
			if key.Slot != nil {
				request.Slots = []common.Hash{*key.Slot}
			}
			results, err := backend.Proofs(t.Context(), at, []verified.ProofRequest{request})
			if err != nil {
				t.Fatal(err)
			}
			result := results[0]
			result.AccountProof = orderedGeneratedProof(t, block.Root(), key.Address.Bytes(), result.AccountProof)
			if key.Slot == nil {
				result.StorageProof = []proof.StorageResult{}
			} else {
				storage := &result.StorageProof[0]
				storage.Proof = orderedGeneratedProof(t, result.StorageHash, key.Slot.Bytes(), storage.Proof)
			}
			key.Result = result
			entry.Entries = append(entry.Entries, key)
		}
		heads = append(heads, entry)
	}
	var pairs []map[string]any
	for index := 1; index < len(heads); index++ {
		name := fmt.Sprintf("pair-%d.json", index)
		writeGeneratedProbe(t, filepath.Join(out, name), map[string]any{"heads": heads[index-1 : index+1]})
		pairs = append(pairs, map[string]any{"path": name, "complete_prefix": len(keys),
			"from": heads[index-1].Header["number"], "to": heads[index].Header["number"]})
	}
	writeGeneratedProbe(t, filepath.Join(out, "manifest.json"), map[string]any{
		"scope": "generated go-pulse test chain", "attempted_transitions": generatedTransitions, "pairs": pairs,
	})
}

func writeGeneratedProbe(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
