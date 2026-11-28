package p2pnet

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// Our eth/69 status must carry a block range go-pulse accepts, and a peer's
// eth/69 status must be accepted.
func TestHandshake69(t *testing.T) {
	n := testNode()
	n.cfg.NetworkID = 369
	local, remote := p2p.MsgPipe()
	defer local.Close()
	errc := make(chan error, 1)
	go func() { errc <- n.handshake(local, eth.ETH69) }()

	msg, err := remote.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	var ours eth.StatusPacket69
	if err := msg.Decode(&ours); err != nil {
		t.Fatalf("our status is not an eth/69 status: %v", err)
	}
	if ours.ProtocolVersion != eth.ETH69 || ours.NetworkID != 369 || ours.Genesis != n.cfg.Genesis.Hash() {
		t.Fatalf("wrong status: %+v", ours)
	}
	rng := eth.BlockRangeUpdatePacket{EarliestBlock: ours.EarliestBlock, LatestBlock: ours.LatestBlock, LatestBlockHash: ours.LatestBlockHash}
	if err := rng.Validate(); err != nil {
		t.Fatalf("go-pulse would reject our block range: %v", err)
	}
	theirs := &eth.StatusPacket69{
		ProtocolVersion: eth.ETH69, NetworkID: 369, Genesis: n.cfg.Genesis.Hash(), ForkID: n.status().ForkID,
		EarliestBlock: 0, LatestBlock: 100, LatestBlockHash: common.Hash{1},
	}
	if err := p2p.Send(remote, eth.StatusMsg, theirs); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("eth/69 handshake failed: %v", err)
	}
}

// eth/69 receipts (no blooms on the wire) must convert to receipts with the
// same receipts root, transaction types, logs and blooms.
func TestReceipts69(t *testing.T) {
	legacy := &types.Receipt{Type: types.LegacyTxType, Status: 1, CumulativeGasUsed: 21000,
		Logs: []*types.Log{{Address: common.Address{1}, Topics: []common.Hash{{2}}, Data: []byte{3}}}}
	dynamic := &types.Receipt{Type: types.DynamicFeeTxType, Status: 0, CumulativeGasUsed: 60000}
	want := types.Receipts{legacy, dynamic}
	for _, r := range want {
		r.Bloom = types.CreateBloom(r)
	}
	enc, err := rlp.EncodeToBytes(&eth.ReceiptsPacket[*eth.ReceiptList69]{RequestId: 7, List: []*eth.ReceiptList69{eth.NewReceiptList69(want)}})
	if err != nil {
		t.Fatal(err)
	}
	var res eth.ReceiptsPacket[*eth.ReceiptList69]
	if err := rlp.DecodeBytes(enc, &res); err != nil {
		t.Fatal(err)
	}
	got, err := receipts69(res.List)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("got %d lists", len(got))
	}
	if types.DeriveSha(got[0], trie.NewStackTrie(nil)) != types.DeriveSha(want, trie.NewStackTrie(nil)) {
		t.Fatal("receipts root differs after eth/69 conversion")
	}
	for i, r := range got[0] {
		if r.Type != want[i].Type || r.Status != want[i].Status || r.Bloom != want[i].Bloom || len(r.Logs) != len(want[i].Logs) {
			t.Errorf("receipt %d: got %+v, want %+v", i, r, want[i])
		}
	}
}
