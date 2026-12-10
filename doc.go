// Package scp implements GlobalPlatform Secure Channel Protocol 03 (SCP03,
// Amendment D) and Secure Channel Protocol 11a/b/c (SCP11, Amendment F) in
// pure Go on top of [github.com/smartcard-go/iso7816].
//
// An established [*Session] implements [iso7816.Transmitter], transparently
// applying C-ENC, C-MAC, R-MAC, and R-ENC to every APDU transmitted through it.
// Sessions are fail-closed: any MAC verification failure, padding error, or
// transport error immediately clears session keys and invalidates the session
// so commands never silently fall back to plaintext or reuse desynchronized
// counters.
package scp
