// Package ccm implements the CCM (Counter with CBC-MAC) AEAD mode
// specified by RFC 3610 and NIST SP 800-38C, suitable for use with
// AES (or any 128-bit block cipher).
//
// CCM is not provided by the Go standard library — stdlib's
// crypto/cipher only exposes GCM. This package fills that gap so
// callers (in particular OpenZFS native-encryption parsers) don't
// have to depend on golang.org/x/crypto for AES-CCM.
//
// The implementation is pure Go, uses only crypto/aes + the
// caller-supplied cipher.Block, and exposes the standard
// cipher.AEAD interface so it composes with any code that already
// understands GCM-style sealed/open.
//
// Parameter ranges:
//
//	nonce size  N  ∈ [7, 13]   (RFC 3610 §3 — encoded as L = 15 - N)
//	tag size    M  ∈ {4, 6, 8, 10, 12, 14, 16}
//	plaintext   P  with len(P) ≤ 2^(8L) - 1
//
// Typical OpenZFS usage: N=12, M=16 (L=3, so the encoded-length
// field is 3 bytes — sufficient for any ZFS block, whose size is at
// most 2^24 bytes less one: the field holds at most 2^24 - 1).
//
// The package does not import unsafe: the overlap check compares
// addresses through reflect.
package ccm

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"reflect"
)

const blockSize = 16

// CCM is the cipher.AEAD wrapper around a 128-bit block cipher
// configured for CCM mode. Construct one with NewCCM.
type CCM struct {
	b         cipher.Block
	nonceSize int
	tagSize   int
}

// NewCCM returns a cipher.AEAD that uses b in CCM mode with the
// given tag and nonce sizes (in bytes). b must have a 16-byte
// block size; tagSize must be one of {4,6,8,10,12,14,16}; nonceSize
// must be in [7, 13].
func NewCCM(b cipher.Block, tagSize, nonceSize int) (cipher.AEAD, error) {
	if b.BlockSize() != blockSize {
		return nil, errors.New("ccm: cipher block size must be 16 bytes")
	}
	if tagSize < 4 || tagSize > 16 || tagSize%2 != 0 {
		return nil, errors.New("ccm: invalid tag size (want 4, 6, 8, 10, 12, 14, or 16)")
	}
	if nonceSize < 7 || nonceSize > 13 {
		return nil, errors.New("ccm: invalid nonce size (want 7..13)")
	}
	return &CCM{b: b, nonceSize: nonceSize, tagSize: tagSize}, nil
}

// NonceSize returns the configured nonce length.
func (c *CCM) NonceSize() int { return c.nonceSize }

// Overhead returns the number of bytes Seal appends after the
// ciphertext (the authentication tag).
func (c *CCM) Overhead() int { return c.tagSize }

// maxPlaintextLen returns the largest plaintext that can be sealed
// for the configured nonce size. L = 15 - N, max = 2^(8L) - 1.
func (c *CCM) maxPlaintextLen() uint64 {
	L := uint(15 - c.nonceSize)
	// For the smallest nonce (7 bytes) L = 8 and the shift is 64: Go defines a
	// shift by the operand's width as 0, and 0-1 wraps to the maximum uint64.
	return (uint64(1) << (8 * L)) - 1
}

// inexactOverlap reports whether x and y share memory but do not start at the
// same address: the case cipher.AEAD forbids and crypto/cipher panics on. Exact
// overlap (dst = plaintext[:0], the in-place form) is allowed. It mirrors
// crypto/internal/fips140/alias.InexactOverlap, which is not importable. The
// addresses come from reflect.Value.Pointer, so the package needs no unsafe.
func inexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	addr := func(p *byte) uintptr { return reflect.ValueOf(p).Pointer() }
	return addr(&x[0]) <= addr(&y[len(y)-1]) && addr(&y[0]) <= addr(&x[len(x)-1])
}

// Seal encrypts and authenticates plaintext, authenticates
// additionalData and appends the result to dst, returning the
// updated slice. The nonce must be NonceSize() bytes long and must
// be unique for any particular key. Seal panics if dst and plaintext
// overlap inexactly (they may be the same slice start, not an offset
// of one another), as crypto/cipher does.
func (c *CCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != c.nonceSize {
		panic("ccm: incorrect nonce length")
	}
	if uint64(len(plaintext)) > c.maxPlaintextLen() {
		panic("ccm: plaintext too large for nonce size")
	}

	tag := c.computeMAC(nonce, plaintext, additionalData)

	ret, out := sliceForAppend(dst, len(plaintext)+c.tagSize)
	if inexactOverlap(out[:len(plaintext)], plaintext) {
		panic("ccm: invalid buffer overlap of output and input")
	}

	// CTR-encrypt plaintext starting at counter = 1.
	c.ctrXOR(out[:len(plaintext)], nonce, 1, plaintext)

	// Encrypt the tag with the counter=0 keystream block.
	var s0 [blockSize]byte
	c.formatCounter(s0[:], nonce, 0)
	c.b.Encrypt(s0[:], s0[:])
	for i := 0; i < c.tagSize; i++ {
		out[len(plaintext)+i] = tag[i] ^ s0[i]
	}
	return ret
}

// Open verifies and decrypts ciphertext, authenticates
// additionalData, and if successful appends the resulting
// plaintext to dst, returning the updated slice. The nonce must be
// NonceSize() bytes long. If the authentication tag does not
// verify Open returns an error and dst is unchanged.
func (c *CCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != c.nonceSize {
		return nil, errors.New("ccm: incorrect nonce length")
	}
	if len(ciphertext) < c.tagSize {
		return nil, errors.New("ccm: ciphertext too short")
	}
	ctLen := len(ciphertext) - c.tagSize
	if uint64(ctLen) > c.maxPlaintextLen() {
		return nil, errors.New("ccm: ciphertext too large for nonce size")
	}

	// CTR-decrypt the body (counter ≥ 1) into a scratch buffer first;
	// only commit to dst on successful tag verification.
	pt := make([]byte, ctLen)
	c.ctrXOR(pt, nonce, 1, ciphertext[:ctLen])

	// Recover the tag the sender computed.
	var s0 [blockSize]byte
	c.formatCounter(s0[:], nonce, 0)
	c.b.Encrypt(s0[:], s0[:])
	wantTag := make([]byte, c.tagSize)
	for i := 0; i < c.tagSize; i++ {
		wantTag[i] = ciphertext[ctLen+i] ^ s0[i]
	}

	// Recompute the tag locally and compare in constant time.
	gotTag := c.computeMAC(nonce, pt, additionalData)
	if subtle.ConstantTimeCompare(wantTag, gotTag[:c.tagSize]) != 1 {
		return nil, authFailed(pt, wantTag, gotTag[:])
	}

	ret, out := sliceForAppend(dst, ctLen)
	copy(out, pt)
	// The scratch holds a second copy of the plaintext: wipe it on success
	// too, together with the recovered tag and keystream block.
	wipe(pt)
	wipe(wantTag)
	wipe(gotTag[:])
	wipe(s0[:])
	return ret, nil
}

// authFailed wipes the scratch plaintext and both tags, then returns the error
// Open reports when the tag does not verify.
func authFailed(pt, wantTag, gotTag []byte) error {
	wipe(pt)
	wipe(wantTag)
	wipe(gotTag)
	return errors.New("ccm: authentication failed")
}

// computeMAC computes the CBC-MAC over [B_0 || AAD-blocks ||
// PT-blocks] as specified in RFC 3610 §2.2 and §2.4. Returns the
// full 16-byte CBC-MAC; callers truncate to tagSize.
// encodeADLen writes RFC 3610's length prefix for the additional data: two
// bytes below 2^16-2^8, else 0xff 0xfe and four bytes, else 0xff 0xff and
// eight.
//
// ⛔ It takes a LENGTH rather than the data because the third case needs
// additional data of 4 GiB, which no test is going to allocate. Left inside
// computeMAC the branch was correct, required by the format, and permanently
// unreachable from a test — so a 100% gate could only have been met by
// deleting it or by lowering the bar. Separating the computation from the
// bytes it describes costs one function and makes the case a table row.
func encodeADLen(n uint64) (hdr [10]byte, hdrLen int) {
	switch {
	case n < (1<<16 - 1<<8):
		binary.BigEndian.PutUint16(hdr[:2], uint16(n))
		return hdr, 2
	case n < (uint64(1) << 32):
		hdr[0] = 0xff
		hdr[1] = 0xfe
		binary.BigEndian.PutUint32(hdr[2:6], uint32(n))
		return hdr, 6
	default:
		hdr[0] = 0xff
		hdr[1] = 0xff
		binary.BigEndian.PutUint64(hdr[2:10], n)
		return hdr, 10
	}
}

func (c *CCM) computeMAC(nonce, plaintext, ad []byte) [blockSize]byte {
	L := 15 - c.nonceSize

	// B_0: flags | nonce | length(plaintext)
	var b0 [blockSize]byte
	flags := byte(0)
	if len(ad) > 0 {
		flags |= 1 << 6
	}
	flags |= byte(((c.tagSize - 2) / 2) << 3)
	flags |= byte(L - 1)
	b0[0] = flags
	copy(b0[1:1+c.nonceSize], nonce)
	encodeLengthBE(b0[1+c.nonceSize:], uint64(len(plaintext)), L)

	// Initial CBC-MAC X = AES(K, B_0)
	var x [blockSize]byte
	c.b.Encrypt(x[:], b0[:])

	// AAD-length prefix block(s), if any.
	if len(ad) > 0 {
		hdr, hdrLen := encodeADLen(uint64(len(ad)))
		c.macAppend(&x, hdr[:hdrLen], ad)
	}

	// Plaintext blocks.
	c.macAppend(&x, plaintext)
	return x
}

// macAppend folds one or more byte slices (concatenated, then
// zero-padded to the next 16-byte boundary) into the running
// CBC-MAC state x.
func (c *CCM) macAppend(x *[blockSize]byte, parts ...[]byte) {
	var buf [blockSize]byte
	var n int
	for _, p := range parts {
		i := 0
		for i < len(p) {
			take := copy(buf[n:], p[i:])
			n += take
			i += take
			if n == blockSize {
				for j := 0; j < blockSize; j++ {
					x[j] ^= buf[j]
				}
				c.b.Encrypt(x[:], x[:])
				n = 0
			}
		}
	}
	if n > 0 {
		// Zero-pad and flush the final partial block.
		for j := n; j < blockSize; j++ {
			buf[j] = 0
		}
		for j := 0; j < blockSize; j++ {
			x[j] ^= buf[j]
		}
		c.b.Encrypt(x[:], x[:])
	}
}

// ctrXOR XORs successive keystream blocks A_i = AES(K, formatCounter(i))
// starting at counter `start` over src into dst.
func (c *CCM) ctrXOR(dst, nonce []byte, start uint64, src []byte) {
	var counter, keystream [blockSize]byte
	i := start
	for off := 0; off < len(src); off += blockSize {
		c.formatCounter(counter[:], nonce, i)
		c.b.Encrypt(keystream[:], counter[:])
		end := off + blockSize
		if end > len(src) {
			end = len(src)
		}
		for j := off; j < end; j++ {
			dst[j] = src[j] ^ keystream[j-off]
		}
		i++
	}
}

// formatCounter builds the 16-byte CTR input A_i = (L-1) | nonce |
// counter_BE_L_bytes for counter value i.
func (c *CCM) formatCounter(out []byte, nonce []byte, i uint64) {
	L := 15 - c.nonceSize
	out[0] = byte(L - 1)
	copy(out[1:1+c.nonceSize], nonce)
	encodeLengthBE(out[1+c.nonceSize:], i, L)
}

// encodeLengthBE writes v as a big-endian L-byte field at the
// start of dst (which must be ≥ L bytes). Mirrors RFC 3610's
// l(m) and i encoding.
func encodeLengthBE(dst []byte, v uint64, L int) {
	for j := L - 1; j >= 0; j-- {
		dst[j] = byte(v)
		v >>= 8
	}
}

// wipe zeroes b.
func wipe(b []byte) { clear(b) }

// sliceForAppend grows in (in place if capacity permits) by n
// bytes and returns the combined slice plus a sub-slice pointing
// at the newly added n-byte region. Mirrors the helper used by
// the stdlib AEAD implementations.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
