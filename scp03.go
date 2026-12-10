package scp

import (
	"context"
	"crypto/rand"
	"fmt"

	"github.com/smartcard-go/iso7816"
)

// SCP03Params configures a GlobalPlatform SCP03 (Amendment D) handshake.
type SCP03Params struct {
	// KVN is the Key Version Number (0x00 selects the card's default key set).
	KVN byte
	// Keys holds the static AES-128, AES-192, or AES-256 ENC, MAC, and optional DEK keys.
	Keys StaticKeys
	// ShortAPDUs disables extended-length APDUs (for legacy readers/cards that
	// only support short 255-byte APDUs). By default extended APDUs are used.
	ShortAPDUs bool
}

// OpenSCP03 performs a GlobalPlatform SCP03 handshake (INITIALIZE UPDATE +
// EXTERNAL AUTHENTICATE at security level 0x33: C-ENC, C-MAC, R-MAC, R-ENC)
// on the currently selected applet over tx.
//
// The caller should call Session.Close when done to zero session keys.
func OpenSCP03(ctx context.Context, tx iso7816.Transmitter, params SCP03Params) (*Session, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil transmitter", ErrInvalidConfig)
	}
	if !validateAESKeyLen(len(params.Keys.Enc)) || len(params.Keys.Enc) != len(params.Keys.Mac) {
		return nil, fmt.Errorf("%w: SCP03 ENC and MAC keys must both be 16, 24, or 32 bytes", ErrInvalidConfig)
	}
	if len(params.Keys.Dek) != 0 && len(params.Keys.Dek) != len(params.Keys.Enc) {
		return nil, fmt.Errorf("%w: SCP03 DEK must be empty or %d bytes", ErrInvalidConfig, len(params.Keys.Enc))
	}

	extended := !params.ShortAPDUs
	var chOpts []iso7816.Option
	if extended {
		chOpts = append(chOpts, iso7816.WithExtendedLength())
	}
	ch := iso7816.NewChannel(tx, chOpts...)

	var hostChallenge [8]byte
	if _, err := rand.Read(hostChallenge[:]); err != nil {
		return nil, fmt.Errorf("scp: generate host challenge: %w", err)
	}

	// 1. INITIALIZE UPDATE (80 50 KVN 00 08 <hostChallenge> 00)
	resp, err := ch.Send(ctx, iso7816.Command{
		CLA:  0x80,
		INS:  0x50,
		P1:   params.KVN,
		P2:   0x00,
		Data: hostChallenge[:],
		Ne:   iso7816.MaxNe,
	})
	if err != nil {
		return nil, fmt.Errorf("scp: initialize update: %w", err)
	}
	if len(resp.Data) < 29 {
		return nil, fmt.Errorf("%w: INITIALIZE UPDATE returned %d bytes, want at least 29", ErrCardAuthentication, len(resp.Data))
	}

	cardChallenge := resp.Data[13:21]
	cardCryptogram := resp.Data[21:29]

	var derivationCtx [16]byte
	copy(derivationCtx[:8], hostChallenge[:])
	copy(derivationCtx[8:], cardChallenge)

	keyBits := uint16(len(params.Keys.Enc) * 8)
	sEnc, err := scp03Derive(params.Keys.Enc, 0x04, derivationCtx[:], keyBits)
	if err != nil {
		return nil, err
	}
	defer clear(sEnc)
	sMac, err := scp03Derive(params.Keys.Mac, 0x06, derivationCtx[:], keyBits)
	if err != nil {
		return nil, err
	}
	defer clear(sMac)
	sRMac, err := scp03Derive(params.Keys.Mac, 0x07, derivationCtx[:], keyBits)
	if err != nil {
		return nil, err
	}
	defer clear(sRMac)

	// 2. Verify card cryptogram (8 bytes, constant-time).
	wantCardCrypto, err := scp03Derive(sMac, 0x00, derivationCtx[:], 64)
	if err != nil {
		return nil, err
	}
	defer clear(wantCardCrypto)
	if !equalConstantTime(cardCryptogram, wantCardCrypto) {
		return nil, fmt.Errorf("%w: card cryptogram mismatch", ErrCardAuthentication)
	}

	// 3. Compute host cryptogram (8 bytes).
	hostCryptogram, err := scp03Derive(sMac, 0x01, derivationCtx[:], 64)
	if err != nil {
		return nil, err
	}
	defer clear(hostCryptogram)

	sess := newSession(tx, extended, sEnc, sMac, sRMac, params.Keys.Dek, [aesBlockSize]byte{})

	// 4. EXTERNAL AUTHENTICATE (84 82 33 00 <hostCryptogram || C-MAC>)
	// Per SCP03 §7.1.2.6: command is MACed in the clear; response has no R-MAC.
	_, sw, err := sess.sendProtected(ctx, iso7816.Command{
		CLA:  0x80,
		INS:  0x82,
		P1:   0x33, // C-DECRYPTION | R-ENCRYPTION | C-MAC | R-MAC
		P2:   0x00,
		Data: hostCryptogram,
		Ne:   iso7816.MaxNe,
	}, false, false)
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("scp: external authenticate: %w", err)
	}
	if sw != 0x9000 {
		_ = sess.Close()
		return nil, fmt.Errorf("scp: external authenticate: %w", &iso7816.Error{INS: 0x82, Status: iso7816.Status(sw)})
	}
	return sess, nil
}
