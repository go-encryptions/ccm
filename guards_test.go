package ccm

import (
	"math"
	"strings"
	"testing"
)

// TestMaxPlaintextLenPerNonceSize pins the bound 2^(8L)-1, L = 15-N, on both
// sides of the 64-bit shift (nonce 7 gives L = 8).
func TestMaxPlaintextLenPerNonceSize(t *testing.T) {
	want := map[int]uint64{
		13: 1<<16 - 1,
		12: 1<<24 - 1,
		11: 1<<32 - 1,
		10: 1<<40 - 1,
		9:  1<<48 - 1,
		8:  1<<56 - 1,
		7:  math.MaxUint64,
	}
	for n, w := range want {
		if got := aead(t, 16, n).maxPlaintextLen(); got != w {
			t.Errorf("nonce %d: maxPlaintextLen = %d, want %d", n, got, w)
		}
	}
}

// TestOpenRefusalsSayWhy asserts which guard fired, not merely that an error
// came back: a later authentication failure would also be an error.
func TestOpenRefusalsSayWhy(t *testing.T) {
	c := aead(t, 16, 13)
	for _, tc := range []struct {
		name, want string
		nonce, ct  []byte
	}{
		{"nonce too short", "nonce length", make([]byte, 4), make([]byte, 32)},
		{"nonce too long", "nonce length", make([]byte, 14), make([]byte, 32)},
		{"shorter than tag", "too short", make([]byte, 13), make([]byte, 15)},
		{"empty", "too short", make([]byte, 13), nil},
		{"longer than L", "too large", make([]byte, 13), make([]byte, 1<<16+16)},
	} {
		_, err := c.Open(nil, tc.nonce, tc.ct, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", tc.name, err, tc.want)
		}
	}
	// Exactly the tag (empty plaintext) and exactly 2^16-1 bytes pass the guards
	// and fail only authentication.
	for _, n := range []int{16, 1<<16 - 1 + 16} {
		_, err := c.Open(nil, make([]byte, 13), make([]byte, n), nil)
		if err == nil || strings.Contains(err.Error(), "too") || strings.Contains(err.Error(), "nonce") {
			t.Errorf("len %d: err = %v, want an authentication failure", n, err)
		}
	}
}

// TestInexactOverlapBothSides asserts the answer on each side of every guard.
func TestInexactOverlapBothSides(t *testing.T) {
	buf := make([]byte, 32)
	for _, tc := range []struct {
		name string
		x, y []byte
		want bool
	}{
		{"nil x", nil, buf, false},
		{"nil y", buf, nil, false},
		{"empty x", buf[:0], buf, false},
		{"empty y", buf, buf[:0], false},
		{"same start", buf[:8], buf[:16], false},
		{"offset overlap", buf[4:16], buf[:8], true},
		{"offset overlap reversed", buf[:8], buf[4:16], true},
		{"adjacent", buf[:8], buf[8:16], false},
		{"disjoint", buf[:8], buf[16:24], false},
	} {
		if got := inexactOverlap(tc.x, tc.y); got != tc.want {
			t.Errorf("%s: inexactOverlap = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestWipeZeroesItsArgument holds the helper Open's wiping rests on: the
// scratch buffers cannot be observed from outside, so the helper is.
func TestWipeZeroesItsArgument(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	wipe(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d = %d after wipe", i, v)
		}
	}
}

// TestFailedOpenLeavesDstUntouched: no plaintext reaches dst, not even its spare
// capacity, before the tag verifies.
func TestFailedOpenLeavesDstUntouched(t *testing.T) {
	c := aead(t, 16, 13)
	nonce := make([]byte, 13)
	ct := c.Seal(nil, nonce, []byte("sixteen byte msg and more"), []byte("ad"))
	ct[len(ct)-1] ^= 1
	dst := make([]byte, 0, 64)
	full := dst[:cap(dst)]
	for i := range full {
		full[i] = 0xAA
	}
	out, err := c.Open(dst, nonce, ct, []byte("ad"))
	if err == nil || out != nil {
		t.Fatalf("tampered ciphertext opened: %v", err)
	}
	for i, v := range full {
		if v != 0xAA {
			t.Fatalf("dst[%d] = %#x after a failed Open", i, v)
		}
	}
}
