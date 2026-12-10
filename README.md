# smartcard-go/scp

Pure-Go (`CGO_ENABLED=0`) GlobalPlatform **SCP03** (Amendment D) and **SCP11a/b/c** (Amendment F) smartcard secure channel library built on [`github.com/smartcard-go/iso7816`](https://github.com/smartcard-go/iso7816).

## Features

- **SCP03** (`OpenSCP03`): AES-128/192/256 static keys, SP 800-108 counter-mode key derivation, card & host cryptograms, full C-ENC / C-MAC / R-MAC / R-ENC (`0x33`).
- **SCP11a / SCP11b / SCP11c** (`OpenSCP11`): P-256 ECKA key agreement, OCE certificate chain upload (`PERFORM SECURITY OPERATION`), ANSI X9.63 KDF (SHA-256), 16-byte receipt verification, and receipt-chained MACs.
- **Transparent `iso7816.Transmitter`**: `*scp.Session` wraps any `iso7816.Transmitter` so any `iso7816.Channel` or higher-level applet SDK (such as `smartcard-go/yubikey` PIV) runs encrypted and authenticated without changes.
- **Fail-closed & zeroized**: any R-MAC mismatch, padding error, transport failure, or `Close()` zeros all session keys and permanently invalidates the session.
- **`scptest`**: in-memory card-side SCP03 + SCP11a/b/c responder for offline testing with `go test -race`.
