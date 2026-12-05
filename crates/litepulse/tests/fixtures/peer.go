// A loopback-only ETH and SNAP peer for testing the Rust RPC service.
// Build from pulselite/ with the vendored Go dependencies.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

func require(err error) {
	if err != nil {
		panic(err)
	}
}

// record appends each transaction of an ETH Transactions message to the file,
// one hexadecimal envelope per line: a typed transaction's bytes are the
// RLP string's content, a legacy transaction's are the RLP list itself.
func record(path string, msg p2p.Msg) error {
	var entries []rlp.RawValue
	if err := msg.Decode(&entries); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	for _, entry := range entries {
		kind, content, _, err := rlp.Split(entry)
		if err != nil {
			return err
		}
		envelope := []byte(entry)
		if kind == rlp.String {
			envelope = content
		}
		if _, err := fmt.Fprintln(file, hex.EncodeToString(envelope)); err != nil {
			return err
		}
	}
	return file.Sync()
}

func runEth(headers []*types.Header, transactions string, stream p2p.MsgReadWriter) error {
	status, err := stream.ReadMsg()
	if err != nil {
		return err
	}
	if status.Code != eth.StatusMsg {
		return fmt.Errorf("expected Status")
	}
	var hello eth.StatusPacket68
	if err := status.Decode(&hello); err != nil {
		return err
	}
	hello.Head = headers[len(headers)-1].Hash()
	if err := p2p.Send(stream, eth.StatusMsg, &hello); err != nil {
		return err
	}
	for {
		msg, err := stream.ReadMsg()
		if err != nil {
			return err
		}
		switch msg.Code {
		case eth.GetBlockHeadersMsg:
			var request eth.GetBlockHeadersPacket
			if err := msg.Decode(&request); err != nil {
				return err
			}
			reply := eth.BlockHeadersPacket{RequestId: request.RequestId}
			for _, header := range headers {
				if request.Origin.Hash == header.Hash() {
					reply.BlockHeadersRequest = append(reply.BlockHeadersRequest, header)
				}
			}
			if err := p2p.Send(stream, eth.BlockHeadersMsg, reply); err != nil {
				return err
			}
		case eth.GetBlockBodiesMsg:
			var request eth.GetBlockBodiesPacket
			if err := msg.Decode(&request); err != nil {
				return err
			}
			reply := eth.BlockBodiesPacket{RequestId: request.RequestId}
			for range request.GetBlockBodiesRequest {
				reply.BlockBodiesResponse = append(reply.BlockBodiesResponse, &eth.BlockBody{})
			}
			if err := p2p.Send(stream, eth.BlockBodiesMsg, reply); err != nil {
				return err
			}
		case eth.GetReceiptsMsg:
			var request eth.GetReceiptsPacket
			if err := msg.Decode(&request); err != nil {
				return err
			}
			require(msg.Discard())
			if err := p2p.SendItems(stream, eth.ReceiptsMsg, request.RequestId, [][]rlp.RawValue{{}}); err != nil {
				return err
			}
		case eth.TransactionsMsg:
			if transactions == "" {
				if err := msg.Discard(); err != nil {
					return err
				}
			} else if err := record(transactions, msg); err != nil {
				return err
			}
		default:
			if err := msg.Discard(); err != nil {
				return err
			}
		}
	}
}

func runSnap(modeFile string, key common.Hash, account types.StateAccount, leaf []byte, stream p2p.MsgReadWriter) error {
	for {
		msg, err := stream.ReadMsg()
		if err != nil {
			return err
		}
		if msg.Code != snap.GetAccountRangeMsg {
			return fmt.Errorf("unexpected fixture SNAP message %d", msg.Code)
		}
		var request snap.GetAccountRangePacket
		if err := msg.Decode(&request); err != nil {
			return err
		}
		mode, err := os.ReadFile(modeFile)
		if err != nil {
			return err
		}
		if string(mode) == "stall" {
			fmt.Fprintln(os.Stderr, "fixture held a SNAP reply")
			// The Rust client has already sent its request. Reading again
			// holds the response until it retires and closes the connection.
			next, err := stream.ReadMsg()
			if err == nil {
				_ = next.Discard()
			}
			return err
		}
		if held, ok := strings.CutPrefix(string(mode), "hold "); ok {
			// Answer correctly, but only after the given duration, so the
			// client's session stays in this exchange while it waits.
			delay, err := time.ParseDuration(held)
			if err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "fixture delayed a SNAP reply")
			time.Sleep(delay)
		}
		sent := account
		if string(mode) == "bad" {
			sent.Balance = uint256.NewInt(account.Balance.Uint64() + 1)
			fmt.Fprintln(os.Stderr, "fixture sent an invalid account reply")
		}
		reply := snap.AccountRangePacket{ID: request.ID, Proof: [][]byte{leaf}}
		if request.Origin == key {
			reply.Accounts = []*snap.AccountData{{Hash: key, Body: types.SlimAccountRLP(sent)}}
		}
		if err := p2p.Send(stream, snap.AccountRangeMsg, reply); err != nil {
			return err
		}
	}
}

func main() {
	modeFile := flag.String("mode-file", "", "path containing good, bad, stall or hold DURATION")
	port := flag.Int("port", 0, "loopback port, zero allocates an ephemeral port")
	timestamp := flag.Uint64("timestamp", 0, "fixed fixture head time in Unix seconds")
	identity := flag.Int("identity", 1, "deterministic fixture key scalar")
	transactions := flag.String("transactions-file", "", "record received transactions here and print two signed by the fixture key")
	flag.Parse()
	key, err := crypto.HexToECDSA(fmt.Sprintf("%064x", *identity))
	require(err)
	wpls := common.HexToAddress("0xA1077a294dde1B09bB078844df40758a5D0f9a27")
	accountKey := crypto.Keccak256Hash(wpls.Bytes())
	account := types.StateAccount{
		Balance: uint256.NewInt(42), Root: types.EmptyRootHash, CodeHash: types.EmptyCodeHash.Bytes(),
	}
	accountRLP, err := rlp.EncodeToBytes(&account)
	require(err)
	leaf, err := rlp.EncodeToBytes([][]byte{append([]byte{0x20}, accountKey.Bytes()...), accountRLP})
	require(err)
	header := &types.Header{
		Number: big.NewInt(17_233_001), Difficulty: big.NewInt(0), GasLimit: 30_000_000,
		Time: *timestamp, Root: crypto.Keccak256Hash(leaf), TxHash: types.EmptyTxsHash,
		ReceiptHash: types.EmptyReceiptsHash, UncleHash: types.EmptyUncleHash, BaseFee: big.NewInt(1),
		WithdrawalsHash: &types.EmptyWithdrawalsHash,
	}
	parent := types.CopyHeader(header)
	parent.Number = new(big.Int).Sub(header.Number, big.NewInt(1))
	parent.Time = header.Time - 1
	header.ParentHash = parent.Hash()
	server := &p2p.Server{Config: p2p.Config{
		PrivateKey: key, MaxPeers: 1, NoDiscovery: true, NoDial: true,
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", *port),
		Name:       "LitePulse loopback fixture",
		Protocols: []p2p.Protocol{
			{Name: "eth", Version: 68, Length: 17, Run: func(_ *p2p.Peer, stream p2p.MsgReadWriter) error {
				return runEth([]*types.Header{parent, header}, *transactions, stream)
			}},
			{Name: "snap", Version: 1, Length: 8, Run: func(_ *p2p.Peer, stream p2p.MsgReadWriter) error {
				return runSnap(*modeFile, accountKey, account, leaf, stream)
			}},
		},
	}}
	require(server.Start())
	node := server.Self()
	fmt.Printf("enode://%x@%s\n", crypto.FromECDSAPub(&key.PublicKey)[1:], server.ListenAddr)
	require(json.NewEncoder(os.Stdout).Encode(map[string]string{
		"block_number": header.Number.String(), "block_hash": header.Hash().Hex(),
		"state_root": header.Root.Hex(), "timestamp": fmt.Sprint(header.Time),
	}))
	if *transactions != "" {
		// The fixture key's account is absent from the fixture state, so it
		// has nonce 0 and balance 0: a zero-cost transaction passes the
		// service's checks and one moving one wei does not. The loopback
		// service runs on the default network, PulseChain (chain ID 369).
		sender := crypto.PubkeyToAddress(key.PublicKey)
		signer := types.NewLondonSigner(big.NewInt(369))
		sign := func(value int64) *types.Transaction {
			tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
				ChainID: big.NewInt(369), Nonce: 0, GasTipCap: big.NewInt(0), GasFeeCap: big.NewInt(0),
				Gas: 21_000, To: &sender, Value: big.NewInt(value),
			})
			require(err)
			return tx
		}
		free, unfunded := sign(0), sign(1)
		encode := func(tx *types.Transaction) string {
			raw, err := tx.MarshalBinary()
			require(err)
			return "0x" + hex.EncodeToString(raw)
		}
		require(json.NewEncoder(os.Stdout).Encode(map[string]string{
			"free": encode(free), "free_hash": free.Hash().Hex(), "unfunded": encode(unfunded),
		}))
	}
	if node.TCP() == 0 {
		panic("missing fixture listen port")
	}
	select {}
}
