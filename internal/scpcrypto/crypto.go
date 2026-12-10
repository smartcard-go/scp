// Package scpcrypto implements RFC 4493 AES-CMAC, SP 800-108 counter-mode KDF,
// ANSI X9.63 KDF, ISO/IEC 9797-1 Method 2 padding, and SCP03/SCP11 AES-CBC ICV
// encryption shared by package scp and package scptest.
package scpcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// BlockSize is the AES block size in bytes (16).
const BlockSize = aes.BlockSize

// ErrBadPadding reports malformed ISO/IEC 9797-1 Method 2 padding.
var ErrBadPadding = errors.New("scp: invalid ISO 9797-1 padding")

// AESCMAC computes RFC 4493 AES-CMAC over the concatenation of chunks.
func AESCMAC(key []byte, chunks ...[]byte) ([BlockSize]byte, error) {
	var out [BlockSize]byte
	block, err := aes.NewCipher(key)
	if err != nil {
		return out, fmt.Errorf("scp: aes-cmac init: %w", err)
	}

	var l [BlockSize]byte
	block.Encrypt(l[:], l[:])
	k1 := leftShiftOneBit(l)
	if l[0]&0x80 != 0 {
		k1[BlockSize-1] ^= 0x87
	}
	k2 := leftShiftOneBit(k1)
	if k1[0]&0x80 != 0 {
		k2[BlockSize-1] ^= 0x87
	}
	defer func() {
		clear(l[:])
		clear(k1[:])
		clear(k2[:])
	}()

	totalLen := 0
	for _, c := range chunks {
		totalLen += len(c)
	}

	var x, buf [BlockSize]byte
	defer func() {
		clear(x[:])
		clear(buf[:])
	}()

	if totalLen == 0 {
		buf[0] = 0x80
		xorBlock(&buf, &k2)
		block.Encrypt(out[:], buf[:])
		return out, nil
	}

	pos := 0
	rem := totalLen
	for _, c := range chunks {
		for len(c) > 0 {
			n := copy(buf[pos:], c)
			pos += n
			c = c[n:]
			rem -= n
			if pos == BlockSize && rem > 0 {
				xorBlock(&buf, &x)
				block.Encrypt(x[:], buf[:])
				pos = 0
			}
		}
	}

	if pos == BlockSize {
		xorBlock(&buf, &k1)
	} else {
		buf[pos] = 0x80
		clear(buf[pos+1:])
		xorBlock(&buf, &k2)
	}
	xorBlock(&buf, &x)
	block.Encrypt(out[:], buf[:])
	return out, nil
}

func leftShiftOneBit(in [BlockSize]byte) [BlockSize]byte {
	var out [BlockSize]byte
	var carry byte
	for i := BlockSize - 1; i >= 0; i-- {
		out[i] = (in[i] << 1) | carry
		carry = in[i] >> 7
	}
	return out
}

func xorBlock(dst, src *[BlockSize]byte) {
	for i := range BlockSize {
		dst[i] ^= src[i]
	}
}

// SCP03Derive implements GlobalPlatform SCP03 §4.1.5 (SP 800-108 counter mode
// with AES-CMAC PRF) for 64-, 128-, 192-, or 256-bit outputs.
func SCP03Derive(key []byte, constant byte, context []byte, bits uint16) ([]byte, error) {
	if bits != 64 && bits != 128 && bits != 192 && bits != 256 {
		return nil, fmt.Errorf("scp: unsupported derivation length %d bits", bits)
	}
	wantBytes := int(bits / 8)
	input := make([]byte, 16+len(context))
	defer clear(input)
	input[11] = constant
	input[12] = 0x00
	binary.BigEndian.PutUint16(input[13:15], bits)
	copy(input[16:], context)

	out := make([]byte, 0, ((wantBytes+BlockSize-1)/BlockSize)*BlockSize)
	for counter := byte(1); len(out) < wantBytes; counter++ {
		input[15] = counter
		mac, err := AESCMAC(key, input)
		if err != nil {
			clear(out)
			return nil, err
		}
		out = append(out, mac[:]...)
		clear(mac[:])
	}
	return out[:wantBytes], nil
}

// X963KDF derives length bytes using ANSI X9.63 / SP 800-56A KDF with SHA-256.
func X963KDF(sharedSecret, sharedInfo []byte, length int) []byte {
	out := make([]byte, 0, ((length+sha256.Size-1)/sha256.Size)*sha256.Size)
	var ctr [4]byte
	h := sha256.New()
	for i := uint32(1); len(out) < length; i++ {
		binary.BigEndian.PutUint32(ctr[:], i)
		h.Reset()
		_, _ = h.Write(sharedSecret)
		_, _ = h.Write(ctr[:])
		_, _ = h.Write(sharedInfo)
		out = h.Sum(out)
	}
	return out[:length]
}

// DeriveICV computes AES-ECB(key, prefix || 0^11 || counter).
func DeriveICV(key []byte, counter uint32, response bool) ([BlockSize]byte, error) {
	var iv [BlockSize]byte
	block, err := aes.NewCipher(key)
	if err != nil {
		return iv, fmt.Errorf("scp: icv cipher: %w", err)
	}
	if response {
		iv[0] = 0x80
	}
	binary.BigEndian.PutUint32(iv[12:16], counter)
	block.Encrypt(iv[:], iv[:])
	return iv, nil
}

// PadISO9797M2 appends 0x80 followed by zero bytes to a multiple of 16 bytes.
func PadISO9797M2(data []byte) []byte {
	padLen := BlockSize - (len(data) % BlockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	out[len(data)] = 0x80
	return out
}

// UnpadISO9797M2 removes ISO/IEC 9797-1 Method 2 padding (0x80 0x00...).
func UnpadISO9797M2(padded []byte) ([]byte, error) {
	if len(padded) == 0 || len(padded)%BlockSize != 0 {
		return nil, ErrBadPadding
	}
	for i := len(padded) - 1; i >= 0; i-- {
		switch padded[i] {
		case 0x00:
			continue
		case 0x80:
			return padded[:i], nil
		default:
			return nil, ErrBadPadding
		}
	}
	return nil, ErrBadPadding
}

// AESCBCEncrypt encrypts block-aligned plaintext under key with the SCP ICV.
func AESCBCEncrypt(key []byte, counter uint32, response bool, plaintext []byte) ([]byte, error) {
	if len(plaintext)%BlockSize != 0 {
		return nil, errors.New("scp: plaintext not a multiple of block size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv, err := DeriveICV(key, counter, response)
	if err != nil {
		return nil, err
	}
	defer clear(iv[:])
	out := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(out, plaintext)
	return out, nil
}

// AESCBCDecrypt decrypts block-aligned ciphertext under key with the SCP ICV.
func AESCBCDecrypt(key []byte, counter uint32, response bool, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%BlockSize != 0 {
		return nil, ErrBadPadding
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv, err := DeriveICV(key, counter, response)
	if err != nil {
		return nil, err
	}
	defer clear(iv[:])
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(out, ciphertext)
	return out, nil
}

// CalculateMAC computes the chained AES-CMAC and returns both the new 16-byte
// chain value and the 8-byte truncated MAC.
func CalculateMAC(key []byte, chain [BlockSize]byte, data []byte) ([BlockSize]byte, [8]byte, error) {
	full, err := AESCMAC(key, chain[:], data)
	if err != nil {
		return [BlockSize]byte{}, [8]byte{}, err
	}
	var trunc [8]byte
	copy(trunc[:], full[:8])
	return full, trunc, nil
}

// EqualConstantTime reports whether a and b have equal length and contents.
func EqualConstantTime(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
