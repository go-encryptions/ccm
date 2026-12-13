<p align="center"><img src="https://raw.githubusercontent.com/go-encryptions/brand/main/social/go-encryptions.png" alt="go-encryptions/ccm" width="720"></p>

# go-encryptions/ccm

[![ci](https://github.com/go-encryptions/ccm/actions/workflows/ci.yml/badge.svg)](https://github.com/go-encryptions/ccm/actions/workflows/ci.yml)

Pure-Go **AES-CCM** (Counter with CBC-MAC) AEAD, per [RFC 3610](https://www.rfc-editor.org/rfc/rfc3610) and [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final). CCM is not in the Go standard library — `crypto/cipher` only exposes GCM — so this package fills the gap **without** pulling in `golang.org/x/crypto`.

It wraps any 128-bit `cipher.Block` (typically `crypto/aes`) and implements the standard `cipher.AEAD` interface, so it drops into anything that already speaks Seal/Open. Built for the [`go-encryptions`](https://github.com/go-encryptions) family; the primary consumer is [`go-encryptions/zfscrypt`](https://github.com/go-encryptions/zfscrypt) (OpenZFS native encryption).

## Install

```sh
go get github.com/go-encryptions/ccm
```

## Usage

```go
block, _ := aes.NewCipher(key)          // 16/24/32-byte AES key
aead, err := ccm.NewCCM(block, 16, 12)  // tagSize=16, nonceSize=12 (the OpenZFS default)
if err != nil { /* ... */ }

ct := aead.Seal(nil, nonce, plaintext, additionalData)
pt, err := aead.Open(nil, nonce, ct, additionalData) // err != nil ⇒ authentication failed
```

## Parameter ranges

| parameter | symbol | allowed | notes |
| --- | --- | --- | --- |
| nonce size | N | `[7, 13]` bytes | encoded as `L = 15 − N` |
| tag size | M | `{4, 6, 8, 10, 12, 14, 16}` | even, 4…16 |
| plaintext | P | `len(P) ≤ 2^(8L) − 1` | with N=12 ⇒ at most 2^24 − 1 bytes (the length field is 3 bytes); tag size 4 is allowed by SP 800-38C but is weak, prefer 8 or more |

`NewCCM` validates all three and returns an error on out-of-range values; `Seal` panics on a wrong-length nonce or oversized plaintext, matching the `cipher.AEAD` contract. It also panics when `dst` and `plaintext` overlap inexactly, as `crypto/cipher` does; `Seal(buf[:0], nonce, buf, ad)` (exact overlap, in place) is allowed.

## Security notes

- Tag verification is constant-time (`crypto/subtle`); `Open` commits to `dst` only after the tag checks out and wipes its scratch buffer on failure.
- Correct CBC-MAC + CTR construction with proper AAD length encoding (RFC 3610 §2.2).
- `Open` wipes its scratch plaintext, recovered tag, recomputed tag and counter-0 keystream block on success as well as on failure. Other internal buffers (CTR keystream, CBC-MAC state) are not wiped; the AES key schedule inside `cipher.Block` is never wiped.
- No weak primitives, no `unsafe` (a test parses the sources and refuses the import), no cgo. Pure Go.

## Verification

- RFC 3610 section 8: all 24 packet vectors, parsed from the RFC text in `testdata/rfc3610.txt`.
- NIST SP 800-38C Appendix C: examples 1 to 4 (AES-128), including the 65536-byte associated data of example 4.
- AES-128, AES-192 and AES-256 across every tag and nonce size against a second CCM built from `crypto/cipher` CBC and CTR (no published AES-192 or AES-256 CCM vector is in these documents).
- `FuzzSealOpen`: round trip, the stdlib-built reference, and refusal of any altered ciphertext, associated data or nonce; for every nonce size from 7 to 13; the seed corpus is committed in `testdata/fuzz`, CI fuzzes for 60 s and runs `govulncheck`.
- There is no `crypto/*` CCM to measure against; performance is not compared.

## License

BSD-3-Clause © the go-encryptions/ccm authors.
