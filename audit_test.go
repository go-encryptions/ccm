package ccm

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"embed"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// srcFS carries the sources, the README and the RFC text inside the test
// binary, so the tests also run where only the compiled binary does (the
// emulated-architecture lanes of CI mount _tbin and nothing else).
//
//go:embed *.go README.md testdata/rfc3610.txt
var srcFS embed.FS

// The README states that the package does not use unsafe. It once imported it
// for the overlap check, so the claim was false: this parses every non-test
// file of the package and refuses the import.
func TestPackageImportsNoUnsafe(t *testing.T) {
	files, err := srcFS.ReadDir(".")
	if err != nil || len(files) == 0 {
		t.Fatalf("readdir: %v (%d files)", err, len(files))
	}
	fset := token.NewFileSet()
	checked := 0
	for _, e := range files {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := srcFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, imp := range f.Imports {
			if imp.Path.Value == `"unsafe"` {
				t.Errorf("%s imports unsafe, but the README says it does not", name)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no non-test source file was checked")
	}
	readme, err := srcFS.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "no `unsafe`") {
		t.Error("README no longer states the no-unsafe property this test holds")
	}
}

// rfcPacket is one packet of RFC 3610 section 8, parsed from testdata.
type rfcPacket struct {
	n          int
	key, nonce []byte
	hdr, body  []byte
	mac        int
	out        []byte
}

var (
	reHex    = regexp.MustCompile(`^[0-9A-Fa-f]{2}$`)
	reHeader = regexp.MustCompile(`with (\d+) cleartext header octets`)
	rePacket = regexp.MustCompile(`Packet Vector #(\d+)`)
)

func hexFields(line string) ([]byte, bool) {
	var b []byte
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil, false
	}
	for _, s := range f {
		if !reHex.MatchString(s) {
			return nil, false
		}
		v, _ := strconv.ParseUint(s, 16, 8)
		b = append(b, byte(v))
	}
	return b, true
}

// parseRFC3610 reads section 8 of the RFC itself (testdata/rfc3610.txt), so
// no vector is transcribed by hand.
func parseRFC3610(t *testing.T) []rfcPacket {
	t.Helper()
	raw, err := srcFS.ReadFile("testdata/rfc3610.txt")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	start := strings.Index(text, "8.  Test Vectors")
	end := strings.Index(text, "9.  Intellectual Property")
	if start < 0 || end < start {
		t.Fatal("section 8 not found in testdata/rfc3610.txt")
	}
	var pkts []rfcPacket
	var cur *rfcPacket
	mode := ""
	hdrLen := 0
	var in []byte
	flush := func() {
		if cur != nil {
			if hdrLen > len(in) {
				t.Fatalf("packet %d: header %d longer than input %d", cur.n, hdrLen, len(in))
			}
			cur.hdr, cur.body = in[:hdrLen], in[hdrLen:]
			pkts = append(pkts, *cur)
		}
	}
	for _, line := range strings.Split(text[start:end], "\n") {
		switch {
		case rePacket.MatchString(line):
			flush()
			n, _ := strconv.Atoi(rePacket.FindStringSubmatch(line)[1])
			cur = &rfcPacket{n: n}
			mode, in, hdrLen = "", nil, 0
		case cur == nil:
		case strings.Contains(line, "AES Key ="):
			cur.key, _ = hexFields(line[strings.Index(line, "=")+1:])
		case strings.Contains(line, "Nonce ="):
			cur.nonce, _ = hexFields(line[strings.Index(line, "=")+1:])
		case strings.Contains(line, "[Input with"):
			hdrLen, _ = strconv.Atoi(reHeader.FindStringSubmatch(line)[1])
			mode = "in"
		case strings.Contains(line, "CBC IV in"):
			mode = ""
		case strings.Contains(line, "CBC-MAC  :"):
			b, _ := hexFields(line[strings.Index(line, ":")+1:])
			cur.mac = len(b)
		case strings.Contains(line, "[Authenticated and Encrypted Output]"):
			mode = "out"
		default:
			if b, ok := hexFields(line); ok {
				switch mode {
				case "in":
					in = append(in, b...)
				case "out":
					cur.out = append(cur.out, b...)
				}
			}
		}
	}
	flush()
	return pkts
}

// RFC 3610 has 24 packet vectors; the hand-written table held the first 8.
func TestRFC3610AllTwentyFourPackets(t *testing.T) {
	pkts := parseRFC3610(t)
	if len(pkts) != 24 {
		t.Fatalf("parsed %d packets, want 24", len(pkts))
	}
	for _, p := range pkts {
		if len(p.key) != 16 || len(p.nonce) != 13 || p.mac == 0 || len(p.out) != len(p.hdr)+len(p.body)+p.mac {
			t.Fatalf("packet %d malformed: key %d nonce %d mac %d out %d hdr %d body %d",
				p.n, len(p.key), len(p.nonce), p.mac, len(p.out), len(p.hdr), len(p.body))
		}
		blk, _ := aes.NewCipher(p.key)
		a, err := NewCCM(blk, p.mac, len(p.nonce))
		if err != nil {
			t.Fatal(err)
		}
		want := p.out[len(p.hdr):]
		if got := a.Seal(nil, p.nonce, p.body, p.hdr); !bytes.Equal(got, want) {
			t.Errorf("packet %d Seal\n got %x\nwant %x", p.n, got, want)
		}
		got, err := a.Open(nil, p.nonce, want, p.hdr)
		if err != nil || !bytes.Equal(got, p.body) {
			t.Errorf("packet %d Open: err=%v equal=%v", p.n, err, bytes.Equal(got, p.body))
		}
	}
}

func hexb(t *testing.T, s string) []byte { return mustHex(t, strings.ReplaceAll(s, " ", "")) }

// NIST SP 800-38C Appendix C, examples 1 to 4 (AES-128, K = 40..4f).
func TestSP80038CAppendixC(t *testing.T) {
	key := hexb(t, "404142434445464748494a4b4c4d4e4f")
	seq := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}
	bigAD := make([]byte, 65536)
	for i := range bigAD {
		bigAD[i] = byte(i)
	}
	cases := []struct {
		name         string
		tag          int
		nonce, ad    []byte
		pt, ct       []byte
		wantCiphered string
	}{
		{"C.1", 4, hexb(t, "10111213141516"), seq(8), hexb(t, "20212223"), nil, "7162015b4dac255d"},
		{"C.2", 6, hexb(t, "1011121314151617"), seq(16), hexb(t, "202122232425262728292a2b2c2d2e2f"), nil,
			"d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd"},
		{"C.3", 8, hexb(t, "101112131415161718191a1b"), seq(20), hexb(t, "202122232425262728292a2b2c2d2e2f3031323334353637"), nil,
			"e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951"},
		{"C.4", 14, hexb(t, "101112131415161718191a1b1c"), bigAD,
			hexb(t, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"), nil,
			"69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72b4ac6bec93e8598e7f0dadbcea5b"},
	}
	blk, _ := aes.NewCipher(key)
	for _, tc := range cases {
		a, err := NewCCM(blk, tc.tag, len(tc.nonce))
		if err != nil {
			t.Fatal(err)
		}
		want := hexb(t, tc.wantCiphered)
		if got := a.Seal(nil, tc.nonce, tc.pt, tc.ad); !bytes.Equal(got, want) {
			t.Errorf("%s Seal\n got %x\nwant %x", tc.name, got, want)
		}
		if got, err := a.Open(nil, tc.nonce, want, tc.ad); err != nil || !bytes.Equal(got, tc.pt) {
			t.Errorf("%s Open: %v", tc.name, err)
		}
	}
}

// refSeal is a second, independent CCM built from crypto/cipher's CBC and CTR
// (SP 800-38C section 6.1, short associated data only). It is the differential
// oracle for every key size, which no published vector covers.
func refSeal(b cipher.Block, tagSize int, nonce, pt, ad []byte) []byte {
	L := 15 - len(nonce)
	b0 := make([]byte, 16)
	b0[0] = byte((tagSize-2)/2)<<3 | byte(L-1)
	if len(ad) > 0 {
		b0[0] |= 0x40
	}
	copy(b0[1:], nonce)
	for i, v := 0, uint64(len(pt)); i < L; i, v = i+1, v>>8 {
		b0[15-i] = byte(v)
	}
	msg := append([]byte(nil), b0...)
	pad := func(x []byte) []byte {
		for len(x)%16 != 0 {
			x = append(x, 0)
		}
		return x
	}
	if len(ad) > 0 {
		msg = append(msg, pad(append([]byte{byte(len(ad) >> 8), byte(len(ad))}, ad...))...)
	}
	msg = append(msg, pad(append([]byte(nil), pt...))...)
	mac := make([]byte, len(msg))
	cipher.NewCBCEncrypter(b, make([]byte, 16)).CryptBlocks(mac, msg)
	tag := mac[len(mac)-16:][:tagSize]

	ctr := func(i byte) []byte {
		a := make([]byte, 16)
		a[0] = byte(L - 1)
		copy(a[1:], nonce)
		a[15] = i
		return a
	}
	s0 := make([]byte, 16)
	b.Encrypt(s0, ctr(0))
	out := make([]byte, len(pt), len(pt)+tagSize)
	cipher.NewCTR(b, ctr(1)).XORKeyStream(out, pt)
	for i := 0; i < tagSize; i++ {
		out = append(out, tag[i]^s0[i])
	}
	return out
}

func TestMatchesStdlibBuiltReference(t *testing.T) {
	for _, ks := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{0x5a}, ks)
		blk, _ := aes.NewCipher(key)
		for tag := 4; tag <= 16; tag += 2 {
			for nl := 7; nl <= 13; nl++ {
				a, err := NewCCM(blk, tag, nl)
				if err != nil {
					t.Fatal(err)
				}
				nonce := bytes.Repeat([]byte{0x11}, nl)
				for _, n := range []int{0, 1, 15, 16, 17, 100} {
					for _, adn := range []int{0, 1, 17} {
						pt, ad := bytes.Repeat([]byte{0xc3}, n), bytes.Repeat([]byte{0x3c}, adn)
						want := refSeal(blk, tag, nonce, pt, ad)
						if got := a.Seal(nil, nonce, pt, ad); !bytes.Equal(got, want) {
							t.Fatalf("key %d tag %d nonce %d pt %d ad %d:\n got %x\nwant %x", ks, tag, nl, n, adn, got, want)
						}
					}
				}
			}
		}
	}
}

// FuzzSealOpen checks the round trip, the stdlib-built reference, and that any
// flipped bit of the ciphertext, the associated data or the nonce is refused.
func FuzzSealOpen(f *testing.F) {
	f.Add(uint8(0), uint8(6), uint8(5), []byte("plaintext"), []byte("ad"), uint8(3))
	f.Add(uint8(1), uint8(0), uint8(0), []byte{}, []byte{}, uint8(0))
	f.Add(uint8(2), uint8(3), uint8(2), bytes.Repeat([]byte{7}, 40), []byte("header"), uint8(9))
	f.Fuzz(func(t *testing.T, ksel, tsel, nsel uint8, pt, ad []byte, flip uint8) {
		key := make([]byte, []int{16, 24, 32}[ksel%3])
		for i := range key {
			key[i] = byte(i) ^ ksel
		}
		blk, _ := aes.NewCipher(key)
		tag, nl := 4+2*int(tsel%7), 7+int(nsel%7)
		a, err := NewCCM(blk, tag, nl)
		if err != nil {
			t.Fatal(err)
		}
		// The reference keeps the CTR counter in one byte (at most 255 blocks)
		// and the AD length in two.
		if len(ad) > 1000 {
			ad = ad[:1000]
		}
		if len(pt) > 4000 {
			pt = pt[:4000]
		}
		nonce := bytes.Repeat([]byte{flip | 1}, nl)
		if uint64(len(pt)) > a.(*CCM).maxPlaintextLen() {
			return
		}
		ct := a.Seal(nil, nonce, pt, ad)
		if !bytes.Equal(ct, refSeal(blk, tag, nonce, pt, ad)) {
			t.Fatal("differs from the stdlib-built reference")
		}
		got, err := a.Open(nil, nonce, ct, ad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("round trip: %v", err)
		}
		bad := append([]byte(nil), ct...)
		bad[int(flip)%len(bad)] ^= 1 << (flip % 8)
		if _, err := a.Open(nil, nonce, bad, ad); err == nil {
			t.Fatal("tampered ciphertext accepted")
		}
		if _, err := a.Open(nil, nonce, ct, append(append([]byte(nil), ad...), 0)); err == nil {
			t.Fatal("changed associated data accepted")
		}
		n2 := append([]byte(nil), nonce...)
		n2[0] ^= 1
		if _, err := a.Open(nil, n2, ct, ad); err == nil {
			t.Fatal("changed nonce accepted")
		}
	})
}
