// Package scptest provides an in-memory GlobalPlatform SCP03 and SCP11a/b/c
// card-side responder that wraps any [iso7816.Transmitter] for offline testing.
package scptest

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"sync"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
	"github.com/smartcard-go/scp"
	"github.com/smartcard-go/scp/internal/scpcrypto"
)

// Config configures an emulated card's static SCP03 and SCP11 keys.
type Config struct {
	// SCP03Keys is the static SCP03 key set. Defaults to scp.DefaultStaticKeys().
	SCP03Keys scp.StaticKeys
	// SCP11Key is the card's static P-256 SCP11 key (SK.SD.ECKA). If nil, a
	// fresh key is generated automatically.
	SCP11Key *ecdh.PrivateKey
	// HostPublicKey is the optional expected OCE static P-256 public key for
	// SCP11a/c. When nil, the responder extracts the public key from the leaf
	// certificate uploaded via PERFORM SECURITY OPERATION (80 2A).
	HostPublicKey *ecdh.PublicKey
}

type sessionState struct {
	sEnc       []byte
	sMac       []byte
	sRMac      []byte
	macChain   [scpcrypto.BlockSize]byte
	encCounter uint32
	hostCrypto []byte // expected host cryptogram during SCP03 EXTERNAL AUTHENTICATE
	established bool
}

// Responder wraps an inner [iso7816.Transmitter] with card-side GlobalPlatform
// SCP03 and SCP11a/b/c support. It implements [iso7816.Transmitter].
type Responder struct {
	inner iso7816.Transmitter

	mu            sync.Mutex
	scp03Keys     scp.StaticKeys
	scp11Key      *ecdh.PrivateKey
	hostPubKey    *ecdh.PublicKey
	uploadedCerts [][]byte
	state         *sessionState
	pendingResp   []byte
	// Fault injection hooks for negative security tests.
	CorruptNextResponseMAC bool
	CorruptNextPadding     bool
}

// Wrap returns a Responder wrapping inner with SCP03 and SCP11a/b/c support.
func Wrap(inner iso7816.Transmitter, cfg Config) *Responder {
	keys := cfg.SCP03Keys
	if len(keys.Enc) == 0 && len(keys.Mac) == 0 {
		keys = scp.DefaultStaticKeys()
	}
	k11 := cfg.SCP11Key
	if k11 == nil {
		var err error
		k11, err = ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
	}
	return &Responder{
		inner:      inner,
		scp03Keys:  keys,
		scp11Key:   k11,
		hostPubKey: cfg.HostPublicKey,
	}
}

// SCP11PublicKey returns the emulated card's static P-256 SCP11 public key.
func (r *Responder) SCP11PublicKey() *ecdh.PublicKey {
	return r.scp11Key.PublicKey()
}

// Transmit implements [iso7816.Transmitter].
func (r *Responder) Transmit(ctx context.Context, rawAPDU []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	cmd, err := iso7816.ParseCommand(rawAPDU)
	if err != nil {
		return sw(0x6F00), nil
	}

	// Serve chained GET RESPONSE bytes if any.
	if cmd.INS == 0xC0 && len(r.pendingResp) > 0 {
		return r.nextChunk(cmd.Ne), nil
	}
	r.pendingResp = nil

	// SELECT resets any active SCP session on the card.
	if cmd.INS == 0xA4 && cmd.P1 == 0x04 && cmd.CLA&0x04 == 0 {
		r.state = nil
		r.uploadedCerts = nil
		return r.inner.Transmit(ctx, rawAPDU)
	}

	// SCP03 INITIALIZE UPDATE (80 50 KVN 00).
	if cmd.CLA == 0x80 && cmd.INS == 0x50 {
		return r.handleInitUpdate(cmd), nil
	}

	// SCP11a/c PERFORM SECURITY OPERATION certificate upload (80 2A).
	if cmd.CLA == 0x80 && cmd.INS == 0x2A {
		r.uploadedCerts = append(r.uploadedCerts, bytes.Clone(cmd.Data))
		return sw(0x9000), nil
	}

	// SCP11b INTERNAL AUTHENTICATE (80 88) or SCP11a/c MUTUAL AUTHENTICATE (80 82).
	if cmd.CLA == 0x80 && (cmd.INS == 0x88 || cmd.INS == 0x82) {
		return r.handleSCP11Auth(cmd), nil
	}

	// Unprotected command passes straight through to inner.
	if cmd.CLA&0x04 == 0 {
		return r.inner.Transmit(ctx, rawAPDU)
	}

	// Protected command: verify C-MAC (and decrypt C-ENC once established).
	if r.state == nil {
		return sw(0x6982), nil
	}
	if len(cmd.Data) < 8 {
		r.state = nil
		return sw(0x6982), nil
	}
	encData := cmd.Data[:len(cmd.Data)-8]
	gotMAC := cmd.Data[len(cmd.Data)-8:]

	macInput := buildCardMACInput(rawAPDU, cmd, encData)
	newChain, wantMAC, err := scpcrypto.CalculateMAC(r.state.sMac, r.state.macChain, macInput)
	if err != nil || !scpcrypto.EqualConstantTime(gotMAC, wantMAC[:]) {
		r.state = nil
		return sw(0x6982), nil
	}
	r.state.macChain = newChain

	// SCP03 EXTERNAL AUTHENTICATE (84 82 33 00).
	if cmd.CLA == 0x84 && cmd.INS == 0x82 && !r.state.established {
		if !scpcrypto.EqualConstantTime(encData, r.state.hostCrypto) {
			r.state = nil
			return sw(0x6300), nil
		}
		r.state.established = true
		r.state.hostCrypto = nil
		return sw(0x9000), nil
	}

	if !r.state.established {
		r.state = nil
		return sw(0x6982), nil
	}

	// Decrypt command data.
	counter := r.state.encCounter
	r.state.encCounter++
	decrypted, err := scpcrypto.AESCBCDecrypt(r.state.sEnc, counter, false, encData)
	if err != nil {
		r.state = nil
		return sw(0x6982), nil
	}
	plainData, err := scpcrypto.UnpadISO9797M2(decrypted)
	if err != nil {
		r.state = nil
		return sw(0x6982), nil
	}

	// Forward unwrapped logical APDU to inner transmitter (reassembling 61 XX).
	plainCmd := iso7816.Command{
		CLA:  cmd.CLA &^ 0x04,
		INS:  cmd.INS,
		P1:   cmd.P1,
		P2:   cmd.P2,
		Data: plainData,
		Ne:   iso7816.MaxNe,
	}
	innerCh := iso7816.NewChannel(r.inner, iso7816.WithExtendedLength())
	resp, err := innerCh.Send(ctx, plainCmd)
	if err != nil {
		if _, ok := errors.AsType[*iso7816.Error](err); !ok {
			return nil, err
		}
	}
	status := uint16(resp.Status)
	respData := resp.Data

	// Wrap response with R-ENC + R-MAC for 9000 / 62xx / 63xx or non-empty data.
	swClass := byte(status >> 8)
	if len(respData) == 0 && status != 0x9000 && swClass != 0x62 && swClass != 0x63 {
		return sw(status), nil
	}

	var outCipher []byte
	if len(respData) > 0 {
		padded := scpcrypto.PadISO9797M2(respData)
		if r.CorruptNextPadding {
			r.CorruptNextPadding = false
			padded[len(padded)-1] ^= 0xFF
		}
		outCipher, err = scpcrypto.AESCBCEncrypt(r.state.sEnc, counter, true, padded)
		if err != nil {
			return sw(0x6F00), nil
		}
	}

	rmacInput := make([]byte, len(outCipher)+2)
	copy(rmacInput, outCipher)
	rmacInput[len(outCipher)] = byte(status >> 8)
	rmacInput[len(outCipher)+1] = byte(status)
	_, rmac, err := scpcrypto.CalculateMAC(r.state.sRMac, r.state.macChain, rmacInput)
	if err != nil {
		return sw(0x6F00), nil
	}
	if r.CorruptNextResponseMAC {
		r.CorruptNextResponseMAC = false
		rmac[0] ^= 0xFF
	}
	payload := append(outCipher, rmac[:]...)
	return r.reply(cmd.Ne, payload, status), nil
}

func (r *Responder) handleInitUpdate(cmd iso7816.Command) []byte {
	if len(cmd.Data) != 8 {
		return sw(0x6A80)
	}
	var cardChallenge [8]byte
	_, _ = rand.Read(cardChallenge[:])

	var derivationCtx [16]byte
	copy(derivationCtx[:8], cmd.Data)
	copy(derivationCtx[8:], cardChallenge[:])

	keyBits := uint16(len(r.scp03Keys.Enc) * 8)
	sEnc, err := scpcrypto.SCP03Derive(r.scp03Keys.Enc, 0x04, derivationCtx[:], keyBits)
	if err != nil {
		return sw(0x6F00)
	}
	sMac, err := scpcrypto.SCP03Derive(r.scp03Keys.Mac, 0x06, derivationCtx[:], keyBits)
	if err != nil {
		return sw(0x6F00)
	}
	sRMac, err := scpcrypto.SCP03Derive(r.scp03Keys.Mac, 0x07, derivationCtx[:], keyBits)
	if err != nil {
		return sw(0x6F00)
	}
	cardCrypto, err := scpcrypto.SCP03Derive(sMac, 0x00, derivationCtx[:], 64)
	if err != nil {
		return sw(0x6F00)
	}
	hostCrypto, err := scpcrypto.SCP03Derive(sMac, 0x01, derivationCtx[:], 64)
	if err != nil {
		return sw(0x6F00)
	}

	r.state = &sessionState{
		sEnc:       sEnc,
		sMac:       sMac,
		sRMac:      sRMac,
		encCounter: 1,
		hostCrypto: hostCrypto,
	}

	resp := make([]byte, 29)
	copy(resp[0:10], []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A})
	resp[10] = cmd.P1
	if resp[10] == 0 {
		resp[10] = 0x01
	}
	resp[11] = 0x03 // SCP03
	resp[12] = 0x70 // i-parameter
	copy(resp[13:21], cardChallenge[:])
	copy(resp[21:29], cardCrypto)
	return r.reply(cmd.Ne, resp, 0x9000)
}

func (r *Responder) handleSCP11Auth(cmd iso7816.Command) []byte {
	is11b := cmd.INS == 0x88
	hostEphBytes, ok := tlv.Find(cmd.Data, 0x5F49)
	if !ok {
		return sw(0x6A80)
	}
	hostEphPK, err := ecdh.P256().NewPublicKey(hostEphBytes)
	if err != nil {
		return sw(0x6A80)
	}

	cardEphSK, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return sw(0x6F00)
	}

	sh1, err := cardEphSK.ECDH(hostEphPK)
	if err != nil {
		return sw(0x6F00)
	}
	var sh2 []byte
	if is11b {
		sh2, err = r.scp11Key.ECDH(hostEphPK)
	} else {
		hostStaticPK := r.hostPubKey
		if hostStaticPK == nil && len(r.uploadedCerts) > 0 {
			leaf, cerr := x509.ParseCertificate(r.uploadedCerts[len(r.uploadedCerts)-1])
			if cerr != nil {
				return sw(0x6982)
			}
			type ecdhConv interface{ ECDH() (*ecdh.PublicKey, error) }
			if c, ok := leaf.PublicKey.(ecdhConv); ok {
				hostStaticPK, err = c.ECDH()
			}
		}
		if hostStaticPK == nil || err != nil {
			return sw(0x6982)
		}
		sh2, err = r.scp11Key.ECDH(hostStaticPK)
	}
	if err != nil {
		return sw(0x6F00)
	}

	secret := append(sh1, sh2...)
	keyBytes := scpcrypto.X963KDF(secret, []byte{0x3C, 0x88, 0x10}, 80)

	cardEphTLV := tlv.Append(nil, 0x5F49, cardEphSK.PublicKey().Bytes())
	receiptInput := append(bytes.Clone(cmd.Data), cardEphTLV...)
	receipt, err := scpcrypto.AESCMAC(keyBytes[0:16], receiptInput)
	if err != nil {
		return sw(0x6F00)
	}

	r.state = &sessionState{
		sEnc:        bytes.Clone(keyBytes[16:32]),
		sMac:        bytes.Clone(keyBytes[32:48]),
		sRMac:       bytes.Clone(keyBytes[48:64]),
		macChain:    receipt,
		encCounter:  1,
		established: true,
	}

	out := append(cardEphTLV, tlv.Append(nil, 0x86, receipt[:])...)
	return r.reply(cmd.Ne, out, 0x9000)
}

func buildCardMACInput(rawAPDU []byte, cmd iso7816.Command, encData []byte) []byte {
	// Detect whether rawAPDU used extended Lc (byte 4 == 0x00 and len >= 7).
	isExt := len(rawAPDU) >= 7 && rawAPDU[4] == 0x00
	lc := len(encData) + 8
	if isExt || lc > 255 {
		out := make([]byte, 7+len(encData))
		out[0], out[1], out[2], out[3] = cmd.CLA, cmd.INS, cmd.P1, cmd.P2
		out[4] = 0x00
		out[5] = byte(lc >> 8)
		out[6] = byte(lc)
		copy(out[7:], encData)
		return out
	}
	out := make([]byte, 5+len(encData))
	out[0], out[1], out[2], out[3] = cmd.CLA, cmd.INS, cmd.P1, cmd.P2
	out[4] = byte(lc)
	copy(out[5:], encData)
	return out
}

func (r *Responder) reply(ne int, data []byte, status uint16) []byte {
	if ne > 256 || len(data) <= 256 {
		out := make([]byte, len(data)+2)
		copy(out, data)
		out[len(data)] = byte(status >> 8)
		out[len(data)+1] = byte(status)
		return out
	}
	limit := ne
	if limit <= 0 || limit > 256 {
		limit = 256
	}
	chunk := bytes.Clone(data[:limit])
	r.pendingResp = append(bytes.Clone(data[limit:]), byte(status>>8), byte(status))
	rem := min(len(data[limit:]), 255)
	return append(chunk, 0x61, byte(rem))
}

func (r *Responder) nextChunk(ne int) []byte {
	if len(r.pendingResp) < 2 {
		return sw(0x6F00)
	}
	data := r.pendingResp[:len(r.pendingResp)-2]
	sw1, sw2 := r.pendingResp[len(r.pendingResp)-2], r.pendingResp[len(r.pendingResp)-1]
	limit := ne
	if limit <= 0 || limit > 256 {
		limit = 256
	}
	if len(data) <= limit {
		out := append(bytes.Clone(data), sw1, sw2)
		r.pendingResp = nil
		return out
	}
	chunk := bytes.Clone(data[:limit])
	r.pendingResp = append(bytes.Clone(data[limit:]), sw1, sw2)
	rem := min(len(data[limit:]), 255)
	return append(chunk, 0x61, byte(rem))
}

func sw(code uint16) []byte { return []byte{byte(code >> 8), byte(code)} }
