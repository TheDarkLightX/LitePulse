package proof

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethdb/memorydb"
	"github.com/ethereum/go-ethereum/trie"
)

type fixturePath struct {
	kind  string
	entry int
	slot  int // -1 identifies an account path, which has no storage slot.
	root  common.Hash
	key   common.Hash
	nodes []hexutil.Bytes
}

func fixturePaths(t testing.TB, f *fixture) []fixturePath {
	t.Helper()
	var paths []fixturePath
	for i, e := range f.Entries {
		verified, err := VerifyAccount(f.Header.Root, e.Address, e.Result)
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		paths = append(paths, fixturePath{"account", i, -1, f.Header.Root, crypto.Keccak256Hash(e.Address.Bytes()), e.Result.AccountProof})
		for j, sp := range e.Result.StorageProof {
			var root common.Hash
			if verified.Account != nil {
				root = verified.Account.Root
			}
			slot, err := ParseStorageKey(sp.Key)
			if err != nil {
				t.Fatalf("entry %d slot %d: %v", i, j, err)
			}
			paths = append(paths, fixturePath{"storage", i, j, root, crypto.Keccak256Hash(slot.Bytes()), sp.Proof})
		}
	}
	return paths
}

func TestR0FixtureProofBytes(t *testing.T) {
	if !testing.Verbose() {
		return // The JSONL inventory is emitted by the explicit measurement command.
	}
	for _, path := range fixturePaths(t, loadFixture(t)) {
		type nodeRow struct {
			Hash  common.Hash `json:"keccak256"`
			Bytes int         `json:"rlp_bytes"`
		}
		row := struct {
			Kind  string    `json:"kind"`
			Entry int       `json:"entry"`
			Slot  int       `json:"slot"`
			Bytes int       `json:"rlp_bytes"`
			Nodes []nodeRow `json:"nodes"`
		}{Kind: path.kind, Entry: path.entry, Slot: path.slot, Nodes: make([]nodeRow, 0, len(path.nodes))}
		for _, node := range path.nodes {
			row.Nodes = append(row.Nodes, nodeRow{crypto.Keccak256Hash(node), len(node)})
			row.Bytes += len(node)
		}
		value, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("R0_SIZE %s\n", value)
	}
}

// BenchmarkR0VerifyProof measures trie traversal after hashing/indexing the
// node bytes and the key outside the timer, just as required by VerifyProof.
func BenchmarkR0VerifyProof(b *testing.B) {
	for _, path := range fixturePaths(b, loadFixture(b)) {
		if path.root == (common.Hash{}) || path.root == types.EmptyRootHash {
			continue // VerifyAccount does not call VerifyProof for empty storage.
		}
		name := fmt.Sprintf("%s_%d", path.kind, path.entry)
		if path.slot >= 0 {
			name = fmt.Sprintf("%s_%d", name, path.slot)
		}
		b.Run(name, func(b *testing.B) {
			db := memorydb.New()
			for _, node := range path.nodes {
				if err := db.Put(crypto.Keccak256(node), node); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := trie.VerifyProof(path.root, path.key[:], db); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkR0VerifyAccount includes the production hashing, indexing,
// field checks and authenticated-node extraction for each fixture bundle.
func BenchmarkR0VerifyAccount(b *testing.B) {
	f := loadFixture(b)
	for i, e := range f.Entries {
		b.Run(fmt.Sprintf("entry_%d", i), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := VerifyAccount(f.Header.Root, e.Address, e.Result); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkR0Keccak(b *testing.B) {
	var nodes []hexutil.Bytes
	for _, path := range fixturePaths(b, loadFixture(b)) {
		nodes = append(nodes, path.nodes...)
	}
	var processed int64
	var index int
	b.ReportAllocs()
	for b.Loop() {
		node := nodes[index]
		crypto.Keccak256Hash(node)
		processed += int64(len(node))
		index++
		if index == len(nodes) {
			index = 0
		}
	}
	// Use actual bytes in the measured repetitions, including any partial cycle.
	b.ReportMetric(float64(processed)/b.Elapsed().Seconds()/1e6, "MB/s")
}
