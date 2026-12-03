package store

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/triedb"
	"github.com/pulsechainlite/pulselite/internal/proof"
)

// Mirror the default RPC cache cap and the Pebble cache used by the service.
const probeCacheCap = 1 << 30
const probePebbleCacheMiB = 64

type probeEntry struct {
	ID      string               `json:"id"`
	Address common.Address       `json:"address"`
	Slot    *common.Hash         `json:"slot"`
	Result  *proof.AccountResult `json:"result"`
}

type probeHead struct {
	Header struct {
		Root common.Hash `json:"stateRoot"`
	} `json:"header"`
	Entries []probeEntry `json:"entries"`
}

type probeDB struct {
	kv    *GenStore
	trie  *triedb.Database
	state *state.CachingDB
}

func openProbeDB(t *testing.T) *probeDB {
	t.Helper()
	kv, err := OpenGenStore(t.TempDir(), probeCacheCap, probePebbleCacheMiB)
	if err != nil {
		t.Fatal(err)
	}
	tdb := triedb.NewDatabase(rawdb.NewDatabase(kv), triedb.HashDefaults)
	return &probeDB{kv: kv, trie: tdb, state: state.NewDatabase(tdb, nil)}
}

func (db *probeDB) close(t *testing.T) {
	t.Helper()
	if err := db.trie.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.kv.Close(); err != nil {
		t.Fatal(err)
	}
}

func probeKind(entry probeEntry) string {
	if entry.Slot == nil {
		return "account"
	}
	return "storage"
}

func checkProbe(t *testing.T, root common.Hash, entry probeEntry) *proof.Verified {
	t.Helper()
	checked, err := proof.VerifyAccount(root, entry.Address, entry.Result)
	if err != nil {
		t.Fatalf("%s: %v", entry.ID, err)
	}
	if entry.Slot == nil && len(checked.Storage) != 0 {
		t.Fatalf("%s: account unexpectedly included storage", entry.ID)
	}
	if entry.Slot != nil {
		if _, ok := checked.Storage[*entry.Slot]; len(checked.Storage) != 1 || !ok {
			t.Fatalf("%s: incorrect storage roster", entry.ID)
		}
	}
	return checked
}

func installProbe(db *probeDB, checked *proof.Verified) error {
	batch := db.kv.NewBatch()
	for digest, blob := range checked.Nodes {
		// Incumbent verified.Source writes verified nodes with the legacy hash key.
		rawdb.WriteLegacyTrieNode(batch, digest, blob)
	}
	return batch.Write()
}

func lookupProbe(db *probeDB, root common.Hash, entry probeEntry) (*types.StateAccount, common.Hash, error) {
	reader, err := db.state.Reader(root)
	if err != nil {
		return nil, common.Hash{}, err
	}
	if entry.Slot != nil {
		slot, err := reader.Storage(entry.Address, *entry.Slot)
		return nil, slot, err
	}
	account, err := reader.Account(entry.Address)
	return account, common.Hash{}, err
}

func requireProbeValue(t *testing.T, entry probeEntry, checked *proof.Verified, account *types.StateAccount, slot common.Hash, err error) any {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", entry.ID, err)
	}
	if entry.Slot != nil {
		if slot != checked.Storage[*entry.Slot] {
			t.Fatalf("%s: cache returned different slot", entry.ID)
		}
		return slot.Hex()
	}
	want := checked.Account
	if account == nil && want == nil {
		return nil
	}
	if account == nil || want == nil || account.Root != want.Root || account.Nonce != want.Nonce ||
		!account.Balance.Eq(want.Balance) || common.BytesToHash(account.CodeHash) != common.BytesToHash(want.CodeHash) {
		t.Fatalf("%s: cache returned different account", entry.ID)
	}
	return map[string]string{
		"nonce": fmt.Sprintf("0x%x", account.Nonce), "balance": common.Hash(account.Balance.Bytes32()).Hex(),
		"storageHash": account.Root.Hex(), "codeHash": common.BytesToHash(account.CodeHash).Hex(),
	}
}

func probeWrite(t *testing.T, row map[string]any) {
	t.Helper()
	data, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("CACHE_PROBE %s\n", data)
}

func probeNs(t *testing.T, profile bool, operation func()) (int64, any, any) {
	t.Helper()
	var before, after runtime.MemStats
	if profile {
		runtime.ReadMemStats(&before)
	}
	start := time.Now()
	operation()
	ns := time.Since(start).Nanoseconds()
	if profile {
		runtime.ReadMemStats(&after)
		return ns, after.Mallocs - before.Mallocs, after.TotalAlloc - before.TotalAlloc
	}
	return ns, nil, nil
}

func probeOp(t *testing.T, profile bool, entry probeEntry, root common.Hash, draw int, op string, fn func()) map[string]any {
	t.Helper()
	ns, allocations, bytes := probeNs(t, profile, fn)
	return map[string]any{
		"arm": "go", "id": entry.ID, "root": root.Hex(), "kind": probeKind(entry), "draw": draw,
		"op": op, "ns": ns, "allocs": allocations, "allocated_bytes": bytes,
	}
}

func TestCacheProbe(t *testing.T) {
	file := os.Getenv("LITEPULSE_CACHE_PROBE")
	if file == "" {
		t.Skip("set LITEPULSE_CACHE_PROBE to run the recorded cache workload")
	}
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Heads []probeHead `json:"heads"`
	}
	if err := json.Unmarshal(body, &fixture); err != nil || len(fixture.Heads) == 0 {
		t.Fatalf("missing fixture heads: %v", err)
	}
	profile := os.Getenv("LITEPULSE_CACHE_ALLOC_PROFILE") == "1"
	switch os.Getenv("LITEPULSE_CACHE_MODE") {
	case "oracle":
		db := openProbeDB(t)
		defer db.close(t)
		for _, head := range fixture.Heads {
			for _, entry := range head.Entries {
				checked := checkProbe(t, head.Header.Root, entry)
				if err := installProbe(db, checked); err != nil {
					t.Fatal(err)
				}
				account, slot, err := lookupProbe(db, head.Header.Root, entry)
				observation := requireProbeValue(t, entry, checked, account, slot, err)
				probeWrite(t, map[string]any{"id": entry.ID, "root": head.Header.Root.Hex(), "observation": observation})
			}
		}
	case "bench":
		draws, err := strconv.Atoi(os.Getenv("LITEPULSE_CACHE_DRAWS"))
		if err != nil || draws <= 0 {
			t.Fatalf("invalid draw count: %v", err)
		}
		offset, err := strconv.Atoi(os.Getenv("LITEPULSE_CACHE_OFFSET"))
		if err != nil || offset < 0 {
			t.Fatalf("invalid draw offset: %v", err)
		}
		for _, kind := range []string{"account", "storage"} {
			probeBench(t, fixture.Heads[0], kind, draws, offset, profile)
		}
	case "carry":
		for draw := 1; draw < len(fixture.Heads); draw++ {
			probeCarry(t, fixture.Heads[draw-1], fixture.Heads[draw], draw-1, profile)
		}
	default:
		t.Fatal("set LITEPULSE_CACHE_MODE to oracle, bench or carry")
	}
}

func probeBench(t *testing.T, head probeHead, kind string, draws, offset int, profile bool) {
	root := head.Header.Root
	var entries []probeEntry
	for _, entry := range head.Entries {
		if probeKind(entry) == kind {
			entries = append(entries, entry)
		}
	}
	if len(entries) == 0 {
		return
	}
	db := openProbeDB(t)
	defer db.close(t)
	var check *proof.Verified
	for draw := 0; draw < draws; draw++ {
		entry := entries[(offset+draw)%len(entries)]
		checkRow := probeOp(t, profile, entry, root, draw, "check", func() { check = checkProbe(t, root, entry) })
		before := db.kv.LogicalBytes()
		var err error
		insertRow := probeOp(t, profile, entry, root, draw, "insert", func() { err = installProbe(db, check) })
		if err != nil {
			t.Fatal(err)
		}
		insertRow["logical_bytes"] = db.kv.LogicalBytes() - before
		insertRow["node_bytes"] = probeNodeBytes(check)
		insertRow["new_nodes"] = len(check.Nodes)
		var account *types.StateAccount
		var slot common.Hash
		lookupRow := probeOp(t, profile, entry, root, draw, "lookup", func() { account, slot, err = lookupProbe(db, root, entry) })
		requireProbeValue(t, entry, check, account, slot, err)
		// Reset key availability, with a primed Pebble memtable and file handles.
		for digest := range check.Nodes {
			if err := db.kv.Delete(digest.Bytes()); err != nil {
				t.Fatal(err)
			}
		}
		for _, row := range []map[string]any{checkRow, insertRow, lookupRow} {
			probeWrite(t, row)
		}
	}
	measureProbeRetention(t, head, kind, entries)
}

func probeNodeBytes(checked *proof.Verified) int {
	var total int
	for _, blob := range checked.Nodes {
		total += len(blob)
	}
	return total
}

func measureProbeRetention(t *testing.T, head probeHead, kind string, entries []probeEntry) {
	root := head.Header.Root
	db := openProbeDB(t)
	defer db.close(t)
	checked := make([]*proof.Verified, len(entries))
	for index, entry := range entries {
		checked[index] = checkProbe(t, root, entry)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	filesBefore := dirSize(db.kv.dir)
	logicalBefore := db.kv.LogicalBytes()
	union := make(map[common.Hash][]byte)
	for _, verified := range checked {
		if err := installProbe(db, verified); err != nil {
			t.Fatal(err)
		}
		for digest, blob := range verified.Nodes {
			union[digest] = blob
		}
	}
	nodeBytes := 0
	for _, blob := range union {
		nodeBytes += len(blob)
	}
	if err := db.kv.SyncKeyValue(); err != nil {
		t.Fatal(err)
	}
	filesAfter := dirSize(db.kv.dir)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(db)
	runtime.KeepAlive(checked)
	probeWrite(t, map[string]any{
		"arm": "go", "op": "retained", "kind": kind, "keys": len(entries),
		"logical_bytes": db.kv.LogicalBytes() - logicalBefore, "node_bytes": nodeBytes,
		"unique_content_bytes": nodeBytes + len(union)*common.HashLength,
		"physical_file_bytes":  int64(filesAfter) - int64(filesBefore),
		"retained_heap_bytes":  int64(after.HeapAlloc) - int64(before.HeapAlloc),
	})
}

func probeCarry(t *testing.T, old, next probeHead, draw int, profile bool) {
	if len(old.Entries) != len(next.Entries) {
		t.Fatal("held roster differs between heads")
	}
	root := next.Header.Root
	for index, entry := range next.Entries {
		db := openProbeDB(t)
		prior := old.Entries[index]
		if entry.ID != prior.ID || entry.Address != prior.Address || probeKind(entry) != probeKind(prior) ||
			(entry.Slot != nil && *entry.Slot != *prior.Slot) {
			t.Fatalf("%s: held key identity changed", entry.ID)
		}
		if err := installProbe(db, checkProbe(t, old.Header.Root, prior)); err != nil {
			t.Fatal(err)
		}
		before := db.kv.LogicalBytes()
		var checked *proof.Verified
		var err error
		row := probeOp(t, profile, entry, root, draw, "carry", func() {
			checked = checkProbe(t, root, entry)
			err = installProbe(db, checked)
		})
		if err != nil {
			t.Fatal(err)
		}
		row["logical_bytes"] = db.kv.LogicalBytes() - before
		row["node_bytes"] = probeNodeBytes(checked)
		account, slot, err := lookupProbe(db, root, entry)
		requireProbeValue(t, entry, checked, account, slot, err)
		db.close(t)
		probeWrite(t, row)
	}
}
