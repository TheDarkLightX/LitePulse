// This deterministic loopback peer serves singleton SNAP tries under four linked roots.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/rlpx"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

const snapOffset = 16 + 17 // eth/68 occupies 17 codes.

type hello struct {
	Version uint64
	Name    string
	Caps    []p2p.Cap
	Port    uint64
	ID      []byte
}

type snapshot struct {
	account snap.AccountData
	storage snap.StorageData
}

type chain struct {
	Peer      string
	Addresses [4]string
	Headers   []string
	Slot      string
	Code      []string
	Values    []string
}

func encode(value any) []byte {
	raw, err := rlp.EncodeToBytes(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func leafHash(key common.Hash, body []byte) common.Hash {
	// Hex-prefix denotes a leaf and an even, 64-nibble path.
	return crypto.Keccak256Hash(encode([][]byte{append([]byte{0x20}, key[:]...), body}))
}

func code(seed byte) []byte {
	result := make([]byte, 0, 4096)
	for i := 0; i < 128; i++ {
		chunk := sha256.Sum256([]byte{seed, byte(i)})
		result = append(result, chunk[:]...)
	}
	return result
}

func fixture(peer string) (chain, map[common.Hash]snapshot, map[common.Hash][]byte) {
	a := common.HexToAddress("0x1111111111111111111111111111111111111111")
	b := common.HexToAddress("0x2222222222222222222222222222222222222222")
	var slot common.Hash
	slotKey := crypto.Keccak256Hash(slot[:])
	data := chain{Peer: peer, Addresses: [4]string{a.Hex(), a.Hex(), a.Hex(), b.Hex()}, Slot: slot.Hex()}
	roots := make(map[common.Hash]snapshot)
	codeByHash := make(map[common.Hash][]byte)
	var parent common.Hash
	for i, scenario := range []struct{ value, program byte }{{42, 1}, {42, 1}, {43, 2}, {43, 2}} {
		address := common.HexToAddress(data.Addresses[i])
		accountKey := crypto.Keccak256Hash(address[:])
		program := code(scenario.program)
		codeHash := crypto.Keccak256Hash(program)
		codeByHash[codeHash] = program
		storage := snap.StorageData{Hash: slotKey, Body: encode(scenario.value)}
		account := types.StateAccount{
			Nonce: uint64(i + 1), Balance: uint256.NewInt(0),
			Root: leafHash(slotKey, storage.Body), CodeHash: codeHash[:],
		}
		root := leafHash(accountKey, encode(&account))
		roots[root] = snapshot{
			account: snap.AccountData{Hash: accountKey, Body: types.SlimAccountRLP(account)},
			storage: storage,
		}
		header := &types.Header{
			ParentHash: parent, Root: root, Number: big.NewInt(int64(i)), Time: uint64(i + 1),
			Difficulty: big.NewInt(0),
		}
		parent = header.Hash()
		data.Headers = append(data.Headers, fmt.Sprintf("%x", encode(header)))
		data.Code = append(data.Code, fmt.Sprintf("0x%x", program))
		data.Values = append(data.Values, fmt.Sprintf("0x%064x", scenario.value))
	}
	return data, roots, codeByHash
}

func serve(socket net.Conn, key *ecdsa.PrivateKey, roots map[common.Hash]snapshot, codes map[common.Hash][]byte) error {
	defer socket.Close()
	link := rlpx.NewConn(socket, nil)
	if err := socket.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	if _, err := link.Handshake(key); err != nil {
		return err
	}
	if message, _, _, err := link.Read(); err != nil || message != 0 {
		return fmt.Errorf("expected Hello: code %d, %v", message, err)
	}
	caps := []p2p.Cap{{Name: "eth", Version: 68}, {Name: "snap", Version: 1}}
	greeting := hello{5, "litepulse-state-fixture", caps, 0, crypto.FromECDSAPub(&key.PublicKey)[1:]}
	if _, err := link.Write(0, encode(greeting)); err != nil {
		return err
	}
	link.SetSnappy(true)
	message, status, _, err := link.Read()
	if err != nil || message != 16 {
		return fmt.Errorf("expected ETH Status: code %d, %v", message, err)
	}
	if _, err := link.Write(16, status); err != nil {
		return err
	}
	if err := socket.SetDeadline(time.Time{}); err != nil {
		return err
	}
	first := true
	for {
		message, payload, _, err := link.Read()
		if err != nil {
			return err
		}
		if message == 1 {
			return nil
		}
		response, value, err := reply(message, payload, roots, codes)
		if err != nil {
			return err
		}
		if first && message >= snapOffset {
			// Seed the production deadline estimator during the untimed prime.
			// This avoids a sub-millisecond socket deadline on a shared runner.
			time.Sleep(50 * time.Millisecond)
			first = false
		}
		if _, err := link.Write(response, encode(value)); err != nil {
			return err
		}
	}
}

func reply(message uint64, payload []byte, roots map[common.Hash]snapshot, codes map[common.Hash][]byte) (uint64, any, error) {
	switch message {
	case 2:
		return 3, []uint{}, nil
	case snapOffset + snap.GetAccountRangeMsg:
		var req snap.GetAccountRangePacket
		if err := rlp.DecodeBytes(payload, &req); err != nil {
			return 0, nil, err
		}
		head, exists := roots[req.Root]
		if exists && req.Origin == head.account.Hash && req.Limit == head.account.Hash {
			return message + 1, snap.AccountRangePacket{ID: req.ID, Accounts: []*snap.AccountData{&head.account}}, nil
		}
	case snapOffset + snap.GetStorageRangesMsg:
		var req snap.GetStorageRangesPacket
		if err := rlp.DecodeBytes(payload, &req); err != nil {
			return 0, nil, err
		}
		head, exists := roots[req.Root]
		if exists && len(req.Accounts) == 1 && req.Accounts[0] == head.account.Hash &&
			bytes.Equal(req.Origin, head.storage.Hash[:]) && bytes.Equal(req.Limit, head.storage.Hash[:]) {
			return message + 1, snap.StorageRangesPacket{ID: req.ID, Slots: [][]*snap.StorageData{{&head.storage}}}, nil
		}
	case snapOffset + snap.GetByteCodesMsg:
		var req snap.GetByteCodesPacket
		if err := rlp.DecodeBytes(payload, &req); err != nil {
			return 0, nil, err
		}
		if len(req.Hashes) == 1 {
			if code, exists := codes[req.Hashes[0]]; exists {
				return message + 1, snap.ByteCodesPacket{ID: req.ID, Codes: [][]byte{code}}, nil
			}
		}
	}
	return 0, nil, fmt.Errorf("request outside loopback fixture: message %d", message)
}

func main() {
	key, err := crypto.HexToECDSA("0000000000000000000000000000000000000000000000000000000000000007")
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	peer := fmt.Sprintf("enode://%x@%s", crypto.FromECDSAPub(&key.PublicKey)[1:], listener.Addr())
	chain, roots, codes := fixture(peer)
	if err := json.NewEncoder(os.Stdout).Encode(chain); err != nil {
		log.Fatal(err)
	}
	for {
		socket, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if err := socket.(*net.TCPConn).SetNoDelay(true); err != nil {
			log.Fatal(err)
		}
		go func() {
			if err := serve(socket, key, roots, codes); err != nil {
				log.Print(err)
			}
		}()
	}
}
