package scp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/smartcard-go/iso7816"
)

// Standard GlobalPlatform SCP Key Identifiers (KID).
const (
	KIDSCP03  byte = 0x01
	KIDSCP11a byte = 0x11
	KIDSCP11b byte = 0x13
	KIDSCP11c byte = 0x15
)

// SecurityDomainAID is the GlobalPlatform Issuer Security Domain AID
// (A0 00 00 01 51 00 00 00) used on YubiKeys to manage SCP keys and read
// SCP11 certificate bundles.
var SecurityDomainAID = []byte{0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00}

// Sentinel errors returned by SCP operations.
var (
	ErrInvalidConfig      = errors.New("scp: invalid configuration")
	ErrCardAuthentication = errors.New("scp: card authentication failed")
	ErrResponseMAC        = errors.New("scp: response MAC verification failed")
	ErrPadding            = errors.New("scp: invalid ISO 9797-1 padding")
	ErrSessionFailed      = errors.New("scp: secure channel closed or failed")
)

// KeyRef identifies an SCP key slot by its Key Identifier (KID) and Key Version
// Number (KVN).
type KeyRef struct {
	KID byte
	KVN byte
}

// String formats r as "KID=0xXX, KVN=0xYY".
func (r KeyRef) String() string {
	return fmt.Sprintf("KID=0x%02X, KVN=0x%02X", r.KID, r.KVN)
}

// DefaultKey is the factory default GlobalPlatform SCP03 AES-128 key
// (404142434445464748494A4B4C4D4E4F) used on unconfigured YubiKeys.
func DefaultKey() []byte {
	return []byte{
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
	}
}

// StaticKeys holds the static AES-128, AES-192, or AES-256 SCP03 key set.
type StaticKeys struct {
	Enc []byte
	Mac []byte
	Dek []byte // optional
}

// DefaultStaticKeys returns a fresh copy of the GlobalPlatform factory default
// SCP03 key set (DefaultKey for Enc, Mac, and Dek).
func DefaultStaticKeys() StaticKeys {
	return StaticKeys{
		Enc: DefaultKey(),
		Mac: DefaultKey(),
		Dek: DefaultKey(),
	}
}

// Clear zeros the key slices in k.
func (k *StaticKeys) Clear() {
	clear(k.Enc)
	clear(k.Mac)
	clear(k.Dek)
}

func validateAESKeyLen(n int) bool {
	return n == 16 || n == 24 || n == 32
}

// Session is an active GlobalPlatform SCP03 or SCP11 secure channel wrapping an
// underlying [iso7816.Transmitter]. It implements [iso7816.Transmitter] so any
// [iso7816.Channel] or application SDK (such as YubiKey PIV) can run over it
// transparently with C-ENC, C-MAC, R-MAC, and R-ENC.
//
// Session is fail-closed: any MAC mismatch, decryption error, or transport
// failure clears all session keys and permanently invalidates the session.
type Session struct {
	mu       sync.Mutex
	tx       iso7816.Transmitter
	ch       *iso7816.Channel
	extended bool

	sEnc       []byte
	sMac       []byte
	sRMac      []byte
	dek        []byte
	macChain   [aesBlockSize]byte
	encCounter uint32
	failed     bool
	closed     bool
}

func newSession(tx iso7816.Transmitter, extended bool, sEnc, sMac, sRMac, dek []byte, macChain [aesBlockSize]byte) *Session {
	var chOpts []iso7816.Option
	if extended {
		chOpts = append(chOpts, iso7816.WithExtendedLength())
	}
	return &Session{
		tx:         tx,
		ch:         iso7816.NewChannel(tx, chOpts...),
		extended:   extended,
		sEnc:       bytes.Clone(sEnc),
		sMac:       bytes.Clone(sMac),
		sRMac:      bytes.Clone(sRMac),
		dek:        bytes.Clone(dek),
		macChain:   macChain,
		encCounter: 1,
	}
}

// Channel returns an [iso7816.Channel] bound to s (using extended-length APDUs
// when s was opened with extended length).
func (s *Session) Channel() *iso7816.Channel {
	if s.extended {
		return iso7816.NewChannel(s, iso7816.WithExtendedLength())
	}
	return iso7816.NewChannel(s)
}

// DEK returns a copy of the session Data Encryption Key (or static DEK for
// SCP03), or nil if none is available. Callers should clear the returned slice.
func (s *Session) DEK() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.closed || len(s.dek) == 0 {
		return nil
	}
	return bytes.Clone(s.dek)
}

// Close zeros all session key material and prevents further APDU exchanges.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalidateLocked()
	s.closed = true
	return nil
}

func (s *Session) invalidateLocked() {
	clear(s.sEnc)
	clear(s.sMac)
	clear(s.sRMac)
	clear(s.dek)
	clear(s.macChain[:])
	s.sEnc = nil
	s.sMac = nil
	s.sRMac = nil
	s.dek = nil
	s.failed = true
}

// Transmit implements [iso7816.Transmitter], wrapping rawAPDU with SCP C-ENC
// and C-MAC and unwrapping the response's R-MAC and R-ENC.
func (s *Session) Transmit(ctx context.Context, rawAPDU []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(rawAPDU)
	if err != nil {
		return nil, fmt.Errorf("scp: parse command: %w", err)
	}
	resp, sw, err := s.sendProtected(ctx, cmd, true, true)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(resp)+2)
	copy(out, resp)
	out[len(resp)] = byte(sw >> 8)
	out[len(resp)+1] = byte(sw)
	return out, nil
}

// sendProtected executes one SCP-protected logical command. When encrypt is
// false (used for SCP03 EXTERNAL AUTHENTICATE), cmd.Data is MACed in the clear;
// when authResp is false, no R-MAC/R-ENC is expected on the response.
func (s *Session) sendProtected(ctx context.Context, cmd iso7816.Command, encrypt, authResp bool) ([]byte, uint16, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.failed {
		return nil, 0, ErrSessionFailed
	}

	cla := cmd.CLA | 0x04

	var encData []byte
	var usedCounter uint32
	if encrypt {
		padded := padISO9797M2(cmd.Data)
		var err error
		encData, err = aesCBCEncrypt(s.sEnc, s.encCounter, false, padded)
		clear(padded)
		if err != nil {
			s.invalidateLocked()
			return nil, 0, fmt.Errorf("scp: encrypt command: %w", err)
		}
		usedCounter = s.encCounter
		s.encCounter++
	} else {
		encData = bytes.Clone(cmd.Data)
	}

	macInput := buildMACInput(cla, cmd.INS, cmd.P1, cmd.P2, encData, s.extended)
	newChain, mac, err := calculateMAC(s.sMac, s.macChain, macInput)
	clear(macInput)
	if err != nil {
		s.invalidateLocked()
		return nil, 0, fmt.Errorf("scp: compute C-MAC: %w", err)
	}
	s.macChain = newChain

	fullData := make([]byte, len(encData)+8)
	copy(fullData, encData)
	copy(fullData[len(encData):], mac[:])
	clear(encData)

	wireCmd := iso7816.Command{
		CLA:  cla,
		INS:  cmd.INS,
		P1:   cmd.P1,
		P2:   cmd.P2,
		Data: fullData,
		Ne:   cmd.Ne,
	}
	if wireCmd.Ne == 0 || (s.extended && wireCmd.Ne <= 256) {
		wireCmd.Ne = iso7816.MaxNe
	}

	resp, err := s.ch.Send(ctx, wireCmd)
	clear(fullData)
	if err != nil {
		if _, ok := errors.AsType[*iso7816.Error](err); !ok {
			s.invalidateLocked()
			return nil, 0, fmt.Errorf("scp: transmit: %w", err)
		}
	}
	sw := uint16(resp.Status)
	respData := resp.Data

	// Per GlobalPlatform SCP03 §6.2.5, error status words (not 9000, 62xx, 63xx)
	// omit R-MAC unless response data is present.
	swClass := byte(sw >> 8)
	if authResp && (len(respData) > 0 || sw == 0x9000 || swClass == 0x62 || swClass == 0x63) {
		if len(respData) < 8 {
			s.invalidateLocked()
			return nil, 0, fmt.Errorf("%w: response too short (%d bytes)", ErrResponseMAC, len(respData))
		}
		msg := respData[:len(respData)-8]
		gotMAC := respData[len(respData)-8:]

		rmacInput := make([]byte, len(msg)+2)
		copy(rmacInput, msg)
		rmacInput[len(msg)] = byte(sw >> 8)
		rmacInput[len(msg)+1] = byte(sw)
		_, wantMAC, err := calculateMAC(s.sRMac, s.macChain, rmacInput)
		clear(rmacInput)
		if err != nil {
			s.invalidateLocked()
			return nil, 0, fmt.Errorf("scp: compute R-MAC: %w", err)
		}
		if !equalConstantTime(gotMAC, wantMAC[:]) {
			s.invalidateLocked()
			return nil, 0, ErrResponseMAC
		}
		if len(msg) > 0 {
			decrypted, err := aesCBCDecrypt(s.sEnc, usedCounter, true, msg)
			if err != nil {
				s.invalidateLocked()
				return nil, 0, fmt.Errorf("scp: decrypt response: %w", err)
			}
			plain, err := unpadISO9797M2(decrypted)
			if err != nil {
				clear(decrypted)
				s.invalidateLocked()
				return nil, 0, err
			}
			out := bytes.Clone(plain)
			clear(decrypted)
			return out, sw, nil
		}
		return nil, sw, nil
	}
	if !authResp && len(respData) > 0 {
		s.invalidateLocked()
		return nil, 0, fmt.Errorf("%w: unexpected response data", ErrCardAuthentication)
	}
	return respData, sw, nil
}

// buildMACInput formats the logical command header + Lc (for len(encData)+8) +
// encData (without the 8-byte MAC or Le) per GlobalPlatform SCP03 §6.2.4.
func buildMACInput(cla, ins, p1, p2 byte, encData []byte, preferExtended bool) []byte {
	lc := len(encData) + 8
	if lc > 255 || preferExtended {
		out := make([]byte, 7+len(encData))
		out[0], out[1], out[2], out[3] = cla, ins, p1, p2
		out[4] = 0x00
		out[5] = byte(lc >> 8)
		out[6] = byte(lc)
		copy(out[7:], encData)
		return out
	}
	out := make([]byte, 5+len(encData))
	out[0], out[1], out[2], out[3] = cla, ins, p1, p2
	out[4] = byte(lc)
	copy(out[5:], encData)
	return out
}
