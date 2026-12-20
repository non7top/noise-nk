package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/flynn/noise"
)

type request struct {
	Op        string   `json:"op"`
	Prologue  string   `json:"prologue"`
	PeerPub   string   `json:"peer_pub"`
	Payload1  string   `json:"payload1"`
	Payload2  string   `json:"payload2"`
	Msg1      string   `json:"msg1"`
	Msg2      string   `json:"msg2"`
	Messages  []string `json:"messages"`
	Incoming  []string `json:"incoming"`
}

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func runResponder(req request) map[string]any {
	kp, err := suite.GenerateKeypair(rand.Reader)
	if err != nil {
		panic(err)
	}
	// Print public key first so Node can initiate with a fresh Go-generated keypair.
	out, _ := json.Marshal(map[string]string{"pub": hex.EncodeToString(kp.Public)})
	fmt.Println(string(out))

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	if !scanner.Scan() {
		panic("unexpected EOF waiting for msg1")
	}
	var step2 request
	if err := json.Unmarshal(scanner.Bytes(), &step2); err != nil {
		panic(err)
	}

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   suite,
		Random:        rand.Reader,
		Pattern:       noise.HandshakeNK,
		Initiator:     false,
		Prologue:      mustHex(step2.Prologue),
		StaticKeypair: kp,
	})
	if err != nil {
		panic(err)
	}
	p1, _, _, err := hs.ReadMessage(nil, mustHex(step2.Msg1))
	if err != nil {
		panic(err)
	}
	msg2, recv, send, err := hs.WriteMessage(nil, mustHex(step2.Payload2))
	if err != nil {
		panic(err)
	}
	hh := hs.ChannelBinding()

	out2, _ := json.Marshal(map[string]string{
		"payload1":       hex.EncodeToString(p1),
		"msg2":           hex.EncodeToString(msg2),
		"handshake_hash": hex.EncodeToString(hh),
	})
	fmt.Println(string(out2))

	if !scanner.Scan() {
		panic("unexpected EOF waiting for transport")
	}
	var step3 request
	if err := json.Unmarshal(scanner.Bytes(), &step3); err != nil {
		panic(err)
	}
	decrypted := make([]string, 0, len(step3.Incoming))
	for _, ct := range step3.Incoming {
		pt, err := recv.Decrypt(nil, nil, mustHex(ct))
		if err != nil {
			panic(err)
		}
		decrypted = append(decrypted, hex.EncodeToString(pt))
	}
	encrypted := make([]string, 0, len(step3.Messages))
	for _, pt := range step3.Messages {
		ct, err := send.Encrypt(nil, nil, mustHex(pt))
		if err != nil {
			panic(err)
		}
		encrypted = append(encrypted, hex.EncodeToString(ct))
	}
	return map[string]any{
		"decrypted": decrypted,
		"encrypted": encrypted,
	}
}

func runInitiator(req request) map[string]any {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		Prologue:    mustHex(req.Prologue),
		PeerStatic:  mustHex(req.PeerPub),
	})
	if err != nil {
		panic(err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, mustHex(req.Payload1))
	if err != nil {
		panic(err)
	}
	out, _ := json.Marshal(map[string]string{"msg1": hex.EncodeToString(msg1)})
	fmt.Println(string(out))

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	if !scanner.Scan() {
		panic("unexpected EOF waiting for msg2")
	}
	var step2 request
	if err := json.Unmarshal(scanner.Bytes(), &step2); err != nil {
		panic(err)
	}
	p2, send, recv, err := hs.ReadMessage(nil, mustHex(step2.Msg2))
	if err != nil {
		panic(err)
	}
	hh := hs.ChannelBinding()

	encrypted := make([]string, 0, len(step2.Messages))
	for _, pt := range step2.Messages {
		ct, err := send.Encrypt(nil, nil, mustHex(pt))
		if err != nil {
			panic(err)
		}
		encrypted = append(encrypted, hex.EncodeToString(ct))
	}
	out2, _ := json.Marshal(map[string]any{
		"payload2":       hex.EncodeToString(p2),
		"handshake_hash": hex.EncodeToString(hh),
		"encrypted":      encrypted,
	})
	fmt.Println(string(out2))

	if !scanner.Scan() {
		panic("unexpected EOF waiting for incoming transport")
	}
	var step3 request
	if err := json.Unmarshal(scanner.Bytes(), &step3); err != nil {
		panic(err)
	}
	decrypted := make([]string, 0, len(step3.Incoming))
	for _, ct := range step3.Incoming {
		pt, err := recv.Decrypt(nil, nil, mustHex(ct))
		if err != nil {
			panic(err)
		}
		decrypted = append(decrypted, hex.EncodeToString(pt))
	}
	return map[string]any{"decrypted": decrypted}
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	if !scanner.Scan() {
		os.Exit(1)
	}
	var req request
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		panic(err)
	}
	var res map[string]any
	switch req.Op {
	case "responder":
		res = runResponder(req)
	case "initiator":
		res = runInitiator(req)
	default:
		panic("unknown op: " + req.Op)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
