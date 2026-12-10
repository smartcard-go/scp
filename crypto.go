package scp

import (
	"errors"

	"github.com/smartcard-go/scp/internal/scpcrypto"
)

const aesBlockSize = scpcrypto.BlockSize

func aesCMAC(key []byte, chunks ...[]byte) ([aesBlockSize]byte, error) {
	return scpcrypto.AESCMAC(key, chunks...)
}

func scp03Derive(key []byte, constant byte, context []byte, bits uint16) ([]byte, error) {
	return scpcrypto.SCP03Derive(key, constant, context, bits)
}

func x963KDF(sharedSecret, sharedInfo []byte, length int) []byte {
	return scpcrypto.X963KDF(sharedSecret, sharedInfo, length)
}

func padISO9797M2(data []byte) []byte { return scpcrypto.PadISO9797M2(data) }

func unpadISO9797M2(padded []byte) ([]byte, error) {
	out, err := scpcrypto.UnpadISO9797M2(padded)
	if errors.Is(err, scpcrypto.ErrBadPadding) {
		return nil, ErrPadding
	}
	return out, err
}

func aesCBCEncrypt(key []byte, counter uint32, response bool, plaintext []byte) ([]byte, error) {
	return scpcrypto.AESCBCEncrypt(key, counter, response, plaintext)
}

func aesCBCDecrypt(key []byte, counter uint32, response bool, ciphertext []byte) ([]byte, error) {
	out, err := scpcrypto.AESCBCDecrypt(key, counter, response, ciphertext)
	if errors.Is(err, scpcrypto.ErrBadPadding) {
		return nil, ErrPadding
	}
	return out, err
}

func calculateMAC(key []byte, chain [aesBlockSize]byte, data []byte) ([aesBlockSize]byte, [8]byte, error) {
	return scpcrypto.CalculateMAC(key, chain, data)
}

func equalConstantTime(a, b []byte) bool { return scpcrypto.EqualConstantTime(a, b) }
