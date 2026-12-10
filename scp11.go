package scp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/iso7816/tlv"
)

// SCP11Params configures a GlobalPlatform SCP11a, SCP11b, or SCP11c
// (Amendment F) key agreement and secure channel handshake.
type SCP11Params struct {
	// KeyRef identifies the card's static SCP11 key (KID must be KIDSCP11a
	// 0x11, KIDSCP11b 0x13, or KIDSCP11c 0x15; KVN is typically 0x01 or 0x02).
	KeyRef KeyRef
	// CardPublicKey is the card's static P-256 ECKA public key (PK.SD.ECKA).
	CardPublicKey *ecdh.PublicKey

	// HostKeyRef, HostPrivateKey (SK.OCE.ECKA), and HostCerts (DER certificate
	// chain in leaf-last order) are required for SCP11a and SCP11c, and ignored
	// for SCP11b.
	HostKeyRef     KeyRef
	HostPrivateKey *ecdh.PrivateKey
	HostCerts      [][]byte

	// ShortAPDUs disables extended-length APDUs. By default extended APDUs are used.
	ShortAPDUs bool
}

// OpenSCP11 performs a GlobalPlatform SCP11a, SCP11b, or SCP11c handshake on
// the currently selected applet over tx and returns an active secure [*Session].
//
// The caller should call Session.Close when done to zero session keys.
func OpenSCP11(ctx context.Context, tx iso7816.Transmitter, params SCP11Params) (*Session, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil transmitter", ErrInvalidConfig)
	}
	if params.CardPublicKey == nil || params.CardPublicKey.Curve() != ecdh.P256() {
		return nil, fmt.Errorf("%w: SCP11 requires a P-256 card public key", ErrInvalidConfig)
	}

	var scpParams byte
	switch params.KeyRef.KID {
	case KIDSCP11a:
		scpParams = 0x01
	case KIDSCP11b:
		scpParams = 0x00
	case KIDSCP11c:
		scpParams = 0x03
	default:
		return nil, fmt.Errorf("%w: unknown SCP11 KID 0x%02X", ErrInvalidConfig, params.KeyRef.KID)
	}
	is11b := params.KeyRef.KID == KIDSCP11b

	if !is11b {
		if params.HostPrivateKey == nil || params.HostPrivateKey.Curve() != ecdh.P256() {
			return nil, fmt.Errorf("%w: SCP11a/c requires a P-256 host private key", ErrInvalidConfig)
		}
		if params.HostKeyRef.KID == 0 {
			return nil, fmt.Errorf("%w: SCP11a/c requires HostKeyRef", ErrInvalidConfig)
		}
		if len(params.HostCerts) == 0 {
			return nil, fmt.Errorf("%w: SCP11a/c requires at least one host certificate", ErrInvalidConfig)
		}
	}

	extended := !params.ShortAPDUs
	var chOpts []iso7816.Option
	if extended {
		chOpts = append(chOpts, iso7816.WithExtendedLength())
	}
	ch := iso7816.NewChannel(tx, chOpts...)

	// 1. For SCP11a/c, upload OCE certificate chain (leaf-last) via PSO (80 2A).
	if !is11b {
		for i, cert := range params.HostCerts {
			p2 := params.HostKeyRef.KID
			if i < len(params.HostCerts)-1 {
				p2 |= 0x80
			}
			if _, err := ch.Send(ctx, iso7816.Command{
				CLA:  0x80,
				INS:  0x2A,
				P1:   params.HostKeyRef.KVN,
				P2:   p2,
				Data: cert,
				Ne:   iso7816.MaxNe,
			}); err != nil {
				return nil, fmt.Errorf("scp: upload SCP11 host certificate %d: %w", i, err)
			}
		}
	}

	// 2. Generate ephemeral P-256 key pair (eSK.OCE.ECKA / ePK.OCE.ECKA).
	ephSK, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("scp: generate ephemeral P-256 key: %w", err)
	}

	// 3. Build key agreement CRT (A6) + host ephemeral public key (5F49).
	const (
		keyUsage byte = 0x3C
		keyType  byte = 0x88
		keyLen   byte = 0x10
	)
	var innerA6 []byte
	innerA6 = tlv.Append(innerA6, 0x90, []byte{0x11, scpParams})
	innerA6 = tlv.Append(innerA6, 0x95, []byte{keyUsage})
	innerA6 = tlv.Append(innerA6, 0x80, []byte{keyType})
	innerA6 = tlv.Append(innerA6, 0x81, []byte{keyLen})

	var keyAgreementData []byte
	keyAgreementData = tlv.Append(keyAgreementData, 0xA6, innerA6)
	keyAgreementData = tlv.Append(keyAgreementData, 0x5F49, ephSK.PublicKey().Bytes())

	// 4. Send INTERNAL AUTHENTICATE (0x88, SCP11b) or MUTUAL AUTHENTICATE (0x82, SCP11a/c).
	ins := byte(0x82)
	if is11b {
		ins = 0x88
	}
	resp, err := ch.Send(ctx, iso7816.Command{
		CLA:  0x80,
		INS:  ins,
		P1:   params.KeyRef.KVN,
		P2:   params.KeyRef.KID,
		Data: keyAgreementData,
		Ne:   iso7816.MaxNe,
	})
	if err != nil {
		return nil, fmt.Errorf("scp: SCP11 key agreement: %w", err)
	}

	// 5. Parse card ephemeral public key (5F49) and 16-byte receipt (86).
	var cardEphBytes, receipt []byte
	var cardEphRaw []byte
	rest := resp.Data
	for len(rest) > 0 {
		elem, next, err := tlv.Decode(rest)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed SCP11 response TLV: %v", ErrCardAuthentication, err)
		}
		rawLen := len(rest) - len(next)
		switch elem.Tag {
		case 0x5F49:
			cardEphBytes = elem.Value
			cardEphRaw = rest[:rawLen]
		case 0x86:
			receipt = elem.Value
		}
		rest = next
	}
	if len(cardEphBytes) == 0 {
		return nil, fmt.Errorf("%w: SCP11 response missing card ephemeral public key (5F49)", ErrCardAuthentication)
	}
	if len(receipt) != aesBlockSize {
		return nil, fmt.Errorf("%w: SCP11 receipt length %d, want 16", ErrCardAuthentication, len(receipt))
	}

	cardEphPK, err := ecdh.P256().NewPublicKey(cardEphBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid card ephemeral P-256 key: %v", ErrCardAuthentication, err)
	}

	// 6. Compute ShSee and ShSes (11b) or ShSss (11a/c).
	sh1, err := ephSK.ECDH(cardEphPK)
	if err != nil {
		return nil, fmt.Errorf("scp: ECDH(eph, card_eph): %w", err)
	}
	defer clear(sh1)

	var sh2 []byte
	if is11b {
		sh2, err = ephSK.ECDH(params.CardPublicKey)
	} else {
		sh2, err = params.HostPrivateKey.ECDH(params.CardPublicKey)
	}
	if err != nil {
		return nil, fmt.Errorf("scp: ECDH(static): %w", err)
	}
	defer clear(sh2)

	sharedSecret := make([]byte, len(sh1)+len(sh2))
	copy(sharedSecret, sh1)
	copy(sharedSecret[len(sh1):], sh2)
	defer clear(sharedSecret)

	// 7. Derive 5 x 16-byte keys via ANSI X9.63 KDF (SHA-256).
	sharedInfo := [3]byte{keyUsage, keyType, keyLen}
	keyBytes := x963KDF(sharedSecret, sharedInfo[:], 80)
	defer clear(keyBytes)

	receiptKey := keyBytes[0:16]
	sEnc := keyBytes[16:32]
	sMac := keyBytes[32:48]
	sRMac := keyBytes[48:64]
	sDek := keyBytes[64:80]

	// 8. Verify 16-byte receipt: AES-CMAC(receiptKey, requestData || TLV(5F49, cardEph)).
	receiptInput := append(keyAgreementData, cardEphRaw...)
	wantReceipt, err := aesCMAC(receiptKey, receiptInput)
	if err != nil {
		return nil, fmt.Errorf("scp: compute SCP11 receipt: %w", err)
	}
	defer clear(wantReceipt[:])
	if !equalConstantTime(receipt, wantReceipt[:]) {
		return nil, fmt.Errorf("%w: SCP11 receipt verification failed", ErrCardAuthentication)
	}

	// 9. For SCP11, the initial MAC chain is the 16-byte receipt.
	var macChain [aesBlockSize]byte
	copy(macChain[:], receipt)
	return newSession(tx, extended, sEnc, sMac, sRMac, sDek, macChain), nil
}
