package scp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/scp"
	"github.com/smartcard-go/scp/internal/scpcrypto"
	"github.com/smartcard-go/scp/scptest"
)

type echoCard struct{}

func (echoCard) Transmit(_ context.Context, apdu []byte) ([]byte, error) {
	cmd, err := iso7816.ParseCommand(apdu)
	if err != nil {
		return []byte{0x6F, 0x00}, nil
	}
	if cmd.INS == 0xAA { // echo back command data
		return append(bytes.Clone(cmd.Data), 0x90, 0x00), nil
	}
	if cmd.INS == 0xBB { // return empty success
		return []byte{0x90, 0x00}, nil
	}
	if cmd.INS == 0xEE { // return error status word (6A82)
		return []byte{0x6A, 0x82}, nil
	}
	return []byte{0x6D, 0x00}, nil
}

// RFC 4493 Appendix D AES-128-CMAC official test vectors.
func TestRFC4493AESCMAC(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	cases := []struct {
		name string
		msg  string
		want string
	}{
		{"empty", "", "bb1d6929e95937287fa37d129b756746"},
		{"16-byte", "6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"40-byte", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411", "dfa66747de9ae63030ca32611497c827"},
		{"64-byte", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", "51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, _ := hex.DecodeString(tc.msg)
			got, err := scpcrypto.AESCMAC(key, msg)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got[:]) != tc.want {
				t.Errorf("CMAC = %x, want %s", got, tc.want)
			}
		})
	}
}

func TestSCP03EndToEndAndFailClosed(t *testing.T) {
	ctx := t.Context()

	for _, keySize := range []int{16, 24, 32} {
		t.Run("AES-"+string(rune('0'+keySize/10))+string(rune('0'+keySize%10)), func(t *testing.T) {
			keys := scp.StaticKeys{
				Enc: bytes.Repeat([]byte{0x11}, keySize),
				Mac: bytes.Repeat([]byte{0x22}, keySize),
				Dek: bytes.Repeat([]byte{0x33}, keySize),
			}
			resp := scptest.Wrap(echoCard{}, scptest.Config{SCP03Keys: keys})
			sess, err := scp.OpenSCP03(ctx, resp, scp.SCP03Params{KVN: 0x01, Keys: keys})
			if err != nil {
				t.Fatalf("OpenSCP03: %v", err)
			}
			defer sess.Close()

			if !bytes.Equal(sess.DEK(), keys.Dek) {
				t.Errorf("DEK mismatch")
			}

			ch := sess.Channel()
			// Multi-command progression (empty data, small data, large extended payload, error SW).
			for _, payload := range [][]byte{
				nil,
				[]byte("hello SCP03"),
				bytes.Repeat([]byte{0xAB}, 1024),
			} {
				ans, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: payload, Ne: iso7816.MaxNe})
				if err != nil {
					t.Fatalf("Send(%d bytes): %v", len(payload), err)
				}
				if !bytes.Equal(ans.Data, payload) {
					t.Errorf("echo mismatch for %d bytes", len(payload))
				}
			}

			// Empty response (9000 with R-MAC only).
			if ans, err := ch.Send(ctx, iso7816.Command{INS: 0xBB, Ne: iso7816.MaxNe}); err != nil || len(ans.Data) != 0 {
				t.Fatalf("empty response = %v, %v", ans, err)
			}

			// Card error status word (6A82 without R-MAC per SCP03 §6.2.5) keeps session healthy.
			if _, err := ch.Send(ctx, iso7816.Command{INS: 0xEE, Ne: iso7816.MaxNe}); err == nil {
				t.Fatal("expected 6A82 error")
			}
			if ans, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("still alive"), Ne: iso7816.MaxNe}); err != nil || string(ans.Data) != "still alive" {
				t.Fatalf("session after 6A82 = %q, %v", ans.Data, err)
			}

			// Tampered response MAC must fail closed and invalidate the session.
			resp.CorruptNextResponseMAC = true
			if _, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("tampered"), Ne: iso7816.MaxNe}); !errors.Is(err, scp.ErrResponseMAC) {
				t.Fatalf("corrupted R-MAC = %v, want ErrResponseMAC", err)
			}
			if _, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("after fail"), Ne: iso7816.MaxNe}); !errors.Is(err, scp.ErrSessionFailed) {
				t.Fatalf("after failure = %v, want ErrSessionFailed", err)
			}
		})
	}

	// Wrong keys fail card authentication.
	resp := scptest.Wrap(echoCard{}, scptest.Config{SCP03Keys: scp.DefaultStaticKeys()})
	badKeys := scp.StaticKeys{Enc: bytes.Repeat([]byte{0xFF}, 16), Mac: bytes.Repeat([]byte{0xFF}, 16)}
	if _, err := scp.OpenSCP03(ctx, resp, scp.SCP03Params{Keys: badKeys}); !errors.Is(err, scp.ErrCardAuthentication) {
		t.Errorf("wrong SCP03 keys = %v, want ErrCardAuthentication", err)
	}
}

func TestSCP11bAndSCP11aEndToEnd(t *testing.T) {
	ctx := t.Context()

	// SCP11b (card-authenticated, ephemeral host key).
	resp := scptest.Wrap(echoCard{}, scptest.Config{})
	sess, err := scp.OpenSCP11(ctx, resp, scp.SCP11Params{
		KeyRef:        scp.KeyRef{KID: scp.KIDSCP11b, KVN: 0x01},
		CardPublicKey: resp.SCP11PublicKey(),
	})
	if err != nil {
		t.Fatalf("OpenSCP11b: %v", err)
	}
	if len(sess.DEK()) != 16 {
		t.Errorf("SCP11b DEK len = %d, want 16", len(sess.DEK()))
	}
	ch := sess.Channel()
	ans, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("hello SCP11b"), Ne: iso7816.MaxNe})
	if err != nil || string(ans.Data) != "hello SCP11b" {
		t.Fatalf("SCP11b echo = %q, %v", ans.Data, err)
	}
	// Corrupted padding must fail closed.
	resp.CorruptNextPadding = true
	if _, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("pad"), Ne: iso7816.MaxNe}); !errors.Is(err, scp.ErrPadding) {
		t.Fatalf("corrupted padding = %v, want ErrPadding", err)
	}
	if _, err := ch.Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("after"), Ne: iso7816.MaxNe}); !errors.Is(err, scp.ErrSessionFailed) {
		t.Fatalf("after padding fail = %v, want ErrSessionFailed", err)
	}

	// SCP11a (mutual authentication with host OCE certificate chain).
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostECDH, err := hostKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "OCE Host"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &hostKey.PublicKey, hostKey)
	if err != nil {
		t.Fatal(err)
	}

	resp11a := scptest.Wrap(echoCard{}, scptest.Config{})
	sess11a, err := scp.OpenSCP11(ctx, resp11a, scp.SCP11Params{
		KeyRef:         scp.KeyRef{KID: scp.KIDSCP11a, KVN: 0x01},
		CardPublicKey:  resp11a.SCP11PublicKey(),
		HostKeyRef:     scp.KeyRef{KID: 0x10, KVN: 0x01},
		HostPrivateKey: hostECDH,
		HostCerts:      [][]byte{certDER},
	})
	if err != nil {
		t.Fatalf("OpenSCP11a: %v", err)
	}
	defer sess11a.Close()
	ans, err = sess11a.Channel().Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("hello SCP11a"), Ne: iso7816.MaxNe})
	if err != nil || string(ans.Data) != "hello SCP11a" {
		t.Fatalf("SCP11a echo = %q, %v", ans.Data, err)
	}
	if err := sess11a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sess11a.Channel().Send(ctx, iso7816.Command{INS: 0xAA, Data: []byte("closed"), Ne: iso7816.MaxNe}); !errors.Is(err, scp.ErrSessionFailed) {
		t.Errorf("after Close = %v, want ErrSessionFailed", err)
	}
}
