package crop

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

// cipherTestCase names a subtest of a cipher type, loose or strict.
func cipherTestCase(ct CipherType, strict bool) string {
	return fmt.Sprintf("%s/strict=%t", ct, strict)
}

// TestSessionCipher_RoundTrip checks that messages sealed by one peer open at
// the other, in both directions, for every cipher type, loose and strict, also
// empty ones, and that Open returns each message's sequence number, the one
// Seal returned for it, and Seal adds exactly Overhead bytes.
func TestSessionCipher_RoundTrip(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, strict := range []bool{false, true} {
			t.Run(cipherTestCase(ct, strict), func(t *testing.T) {
				t.Parallel()

				a, b := newSessionPair(t, ct, strict)
				wantOverhead := map[CipherType]int{CipherTypeAES256GCM: 32, CipherTypeChaCha20Poly1305: 20}[ct]
				if a.Overhead() != wantOverhead || a.Type() != ct {
					t.Fatalf("Overhead() = %d, Type() = %s", a.Overhead(), a.Type())
				}
				for i, msg := range [][]byte{[]byte("hello"), {}, bytes.Repeat([]byte{7}, 1500)} {
					for _, peers := range []struct{ from, to SessionCipher }{{a, b}, {b, a}} {
						sealed, sealSeq, err := peers.from.Seal(nil, msg, []byte("header"))
						if err != nil {
							t.Fatal(err)
						}
						if len(sealed) != len(msg)+wantOverhead {
							t.Fatalf("sealed %d bytes into %d", len(msg), len(sealed))
						}
						opened, seq, err := peers.to.Open(nil, sealed, []byte("header"))
						if err != nil {
							t.Fatalf("message %d: %v", i, err)
						}
						if seq != uint64(i+1) || seq != sealSeq || !bytes.Equal(opened, msg) {
							t.Fatalf("message %d: opened %q with sequence number %d, sealed with %d", i, opened, seq, sealSeq)
						}
					}
				}
			})
		}
	}
}

// TestSessionCipher_Order checks the replay protection: a loose cipher accepts
// messages up to 64 sequence numbers out of order, a strict one only rising
// ones, and neither accepts a message twice or an older one.
func TestSessionCipher_Order(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, strict := range []bool{false, true} {
			t.Run(cipherTestCase(ct, strict), func(t *testing.T) {
				t.Parallel()

				a, b := newSessionPair(t, ct, strict)
				sealed := make([][]byte, 71) // Index = sequence number.
				for seq := 1; seq < len(sealed); seq++ {
					var err error
					if sealed[seq], _, err = a.Seal(nil, []byte("m"), nil); err != nil {
						t.Fatal(err)
					}
				}

				open := func(seq int) error {
					_, _, err := b.Open(nil, sealed[seq], nil)
					return err
				}
				if err := open(70); err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					seq         int
					looseAccept bool
				}{
					{70, false}, // Replay.
					{6, true},   // 64 behind the highest.
					{6, false},  // Replay of a late message.
					{5, false},  // 65 behind: out of the window.
					{40, true},
				} {
					err := open(tc.seq)
					accept := tc.looseAccept && !strict
					switch {
					case accept && err != nil:
						t.Errorf("message %d: %v", tc.seq, err)
					case !accept && !errors.Is(err, ErrDecryptionFailed):
						t.Errorf("message %d: got %v, want ErrDecryptionFailed", tc.seq, err)
					}
				}
			})
		}
	}
}

// TestSessionCipher_InPlace checks the in-place layout that callers such as
// Mycoria use, sealed by both ends, which seal AES-256-GCM with counter and
// with random nonces: Seal writes the sealed message over the buffer that
// holds the plaintext SessionSeqSize bytes past dst, also after a header that
// dst holds and that is the additional data; Open leaves the plaintext there;
// a replay opened in place leaves no plaintext in its buffer; a buffer without
// room leaves the plaintext as it was; and a plaintext at the start of the
// buffer, where the sequence number goes, panics instead of sealing a changed
// plaintext, and Open with cipher.AEAD's in-place form panics outside FIPS 140
// mode. AES-256-GCM also seals alike with both kinds of nonces when the
// additional data lies in the output, which Seal's doc forbids, so that a
// program tested in FIPS 140 mode works outside it; and Open, which in FIPS
// 140 mode writes past the plaintext, opens a message whose additional data
// lies there.
func TestSessionCipher_InPlace(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			x, y := newSessionPair(t, ct, false)
			msg := []byte("a message sealed in place")
			ad := []byte("header")
			for _, ends := range [][2]SessionCipher{{x, y}, {y, x}} {
				a, b := ends[0], ends[1]
				for _, header := range []string{"", "8 bytes!"} {
					h := len(header)
					buf := make([]byte, h+len(msg)+a.Overhead())
					copy(buf, header)
					copy(buf[h+SessionSeqSize:], msg)
					sealed, _, err := a.Seal(buf[:h], buf[h+SessionSeqSize:h+SessionSeqSize+len(msg)], buf[:h])
					if err != nil {
						t.Fatal(err)
					}
					if &sealed[0] != &buf[0] || len(sealed) != len(buf) || string(sealed[:h]) != header {
						t.Fatalf("not sealed in place after header %q", header)
					}
					body := sealed[h:]
					replay := slices.Clone(body)
					opened, _, err := b.Open(body[SessionSeqSize:SessionSeqSize], body, sealed[:h])
					if err != nil {
						t.Fatal(err)
					}
					if &opened[0] != &body[SessionSeqSize] || !bytes.Equal(opened, msg) {
						t.Fatalf("opened %q, not in place", opened)
					}
					if _, _, err := b.Open(replay[SessionSeqSize:SessionSeqSize], replay, sealed[:h]); !errors.Is(err, ErrDecryptionFailed) {
						t.Fatalf("replay: got %v, want ErrDecryptionFailed", err)
					}
					if !allZero(replay[SessionSeqSize : SessionSeqSize+len(msg)]) {
						t.Fatal("a rejected replay left plaintext in the buffer")
					}
				}

				// Without room, Seal allocates and leaves the buffer as it was.
				short := make([]byte, SessionSeqSize+len(msg))
				copy(short[SessionSeqSize:], msg)
				before := slices.Clone(short)
				sealed, _, err := a.Seal(short[:0], short[SessionSeqSize:], ad)
				if err != nil {
					t.Fatal(err)
				}
				if &sealed[0] == &short[0] || !bytes.Equal(short, before) {
					t.Fatal("Seal without room changed the buffer")
				}
				if opened, _, err := b.Open(nil, sealed, ad); err != nil || !bytes.Equal(opened, msg) {
					t.Fatalf("opened %q, %v", opened, err)
				}

				// The plaintext where the sequence number goes panics.
				wrong := make([]byte, len(msg), len(msg)+a.Overhead())
				copy(wrong, msg)
				func() {
					defer func() {
						if recover() == nil {
							t.Error("Seal of a plaintext at the start of its buffer did not panic")
						}
					}()
					_, _, _ = a.Seal(wrong[:0], wrong, ad)
				}()
				// Seal reserves the sequence number without writing it, so that
				// the caller's plaintext stays as it was.
				if !bytes.Equal(wrong, msg) {
					t.Error("Seal of a plaintext at the start of its buffer changed it")
				}

				// cipher.AEAD's in-place form for Open panics, as Open's doc
				// says, except through Go's GCM with random nonces in FIPS
				// 140 mode.
				if s := b.(*sessionCipher); !s.cipherType.nonceInMessage() || s.gcmCounter {
					sealed, _, err := a.Seal(nil, msg, ad)
					if err != nil {
						t.Fatal(err)
					}
					func() {
						defer func() {
							if recover() == nil {
								t.Error("Open with sealed[:0] as dst did not panic")
							}
						}()
						_, _, _ = b.Open(sealed[:0], sealed, ad)
					}()
				}

				if ct == CipherTypeAES256GCM {
					buf := make([]byte, len(msg)+a.Overhead())
					copy(buf[SessionSeqSize:], msg)
					adInOutput := buf[SessionSeqSize+len(msg):][:len(ad)]
					copy(adInOutput, ad)
					sealed, _, err := a.Seal(buf[:0], buf[SessionSeqSize:SessionSeqSize+len(msg)], adInOutput)
					if err != nil {
						t.Fatal(err)
					}
					out := make([]byte, len(sealed))
					adPastPlaintext := out[len(msg):][:len(ad)]
					copy(adPastPlaintext, ad)
					if opened, _, err := b.Open(out[:0], sealed, adPastPlaintext); err != nil || !bytes.Equal(opened, msg) {
						t.Fatalf("additional data in and past the output: opened %q, %v", opened, err)
					}
				}
			}
		})
	}
}

// TestSessionCipher_GCMNonces checks the nonces of AES-256-GCM sessions, both
// outside Go's FIPS 140 mode and under GODEBUG=fips140=on: with counter
// nonces, as outside FIPS 140 mode, a message carries the fixed field of its
// key period followed by its sequence number (NIST SP 800-38D, 8.2.1), and
// the next key period has a fixed field of its own; with random nonces, as in
// FIPS 140 mode, which refuses or does not approve other nonces, a random
// one. TestSessionCipher_FIPS140Interop checks which kind NewSessionCipher
// picks in each mode, and TestSessionCipher_RoundTrip that each end opens the
// other's messages.
func TestSessionCipher_GCMNonces(t *testing.T) {
	t.Parallel()

	a, b := newSessionPairFrom(t, CipherTypeAES256GCM, false, testKeyMaterial32)
	nonceOf := func(s SessionCipher) (fixed []byte, counter uint64) {
		t.Helper()
		sealed, _, err := s.Seal(nil, []byte("m"), nil)
		if err != nil {
			t.Fatal(err)
		}
		nonce := sealed[len(sealed)-cipherNonceSize:]
		return nonce[:4], binary.BigEndian.Uint64(nonce[4:])
	}

	if _, counter := nonceOf(b); counter == 1 {
		t.Fatal("a random nonce ends in its sequence number")
	}

	fixed1, counter1 := nonceOf(a)
	fixed2, counter2 := nonceOf(a)
	if counter1 != 1 || counter2 != 2 || !bytes.Equal(fixed1, fixed2) {
		t.Fatalf("counter nonces %x ‖ %d, %x ‖ %d: want one fixed field followed by the sequence numbers 1 and 2", fixed1, counter1, fixed2, counter2)
	}
	next := a.(*sessionCipher).periodStart(1)
	setNextSealSeq(t, a, next)
	if fixed, counter := nonceOf(a); counter != next || bytes.Equal(fixed, fixed1) {
		t.Fatalf("counter nonce %x ‖ %d of key period 1: want a fixed field of its own followed by %d", fixed, counter, next)
	}
}

// TestSessionCipher_Tamper checks that Open rejects every changed message with
// ErrDecryptionFailed, at both ends, which open AES-256-GCM through counter
// and random-nonce GCM: a changed sequence number, nonce, ciphertext or tag, a
// truncated or extended message, sequence number 0, and additional data that
// differs in its first or last byte, is shorter, longer or missing, both for a
// header that fits AES-256-GCM's buffer for the additional data and for a
// longer one, so that every byte of a header is authenticated. The genuine
// message opens afterwards, so that forgeries change no state.
func TestSessionCipher_Tamper(t *testing.T) {
	t.Parallel()

	headers := [][]byte{[]byte("header"), bytes.Repeat([]byte("long header "), gcmADBufferSize/12+1)}
	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			x, y := newSessionPair(t, ct, false)
			for _, ends := range [][2]SessionCipher{{x, y}, {y, x}} {
				a, b := ends[0], ends[1]
				for _, ad := range headers {
					sealed, _, err := a.Seal(nil, []byte("the message"), ad)
					if err != nil {
						t.Fatal(err)
					}
					zeroSeq := slices.Clone(sealed)
					clear(zeroSeq[:SessionSeqSize])
					// AES-256-GCM's nonce follows the tag.
					tagEnd := len(sealed)
					if ct.nonceInMessage() {
						tagEnd -= cipherNonceSize
					}
					cases := map[string]struct {
						sealed, ad []byte
					}{
						"additional data, first byte": {sealed, flipped(ad, 0)},
						"additional data, last byte":  {sealed, flipped(ad, len(ad)-1)},
						"shorter additional data":     {sealed, ad[:len(ad)-1]},
						"longer additional data":      {sealed, append(slices.Clone(ad), 0)},
						"no additional data":          {sealed, nil},
						"sequence number":             {flipped(sealed, 2), ad},
						"sequence number 0":           {zeroSeq, ad},
						"ciphertext":                  {flipped(sealed, SessionSeqSize), ad},
						"tag":                         {flipped(sealed, tagEnd-1), ad},
						"truncated":                   {sealed[:len(sealed)-1], ad},
						"extended":                    {append(slices.Clone(sealed), 0), ad},
						"shorter than overhead":       {sealed[:a.Overhead()-1], ad},
						"empty":                       {nil, ad},
					}
					if ct.nonceInMessage() {
						cases["nonce"] = struct{ sealed, ad []byte }{flipped(sealed, tagEnd), ad}
					}
					for name, tc := range cases {
						if _, _, err := b.Open(nil, tc.sealed, tc.ad); !errors.Is(err, ErrDecryptionFailed) {
							t.Errorf("%d-byte header, %s: got %v, want ErrDecryptionFailed", len(ad), name, err)
						}
					}
					if _, _, err := b.Open(nil, sealed, ad); err != nil {
						t.Fatalf("%d-byte header, the genuine message after the forgeries: %v", len(ad), err)
					}
				}
			}
		})
	}
}

// TestSessionCipher_Reflection checks that a message never opens at its own
// sender: each direction has its own keys, so that an attacker cannot reflect
// a peer's messages back to it.
func TestSessionCipher_Reflection(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, _ := newSessionPair(t, ct, false)
			sealed, _, err := a.Seal(nil, []byte("message"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := a.Open(nil, sealed, nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("reflected message: got %v, want ErrDecryptionFailed", err)
			}
		})
	}
}

// TestSessionCipher_Sizes checks the size bound of 262 128 bytes of plaintext
// and additional data: Seal refuses more before it uses a sequence number,
// with an error that does not match ErrNewKeyNeeded, as the session still
// seals smaller messages, and Open rejects a longer message before any work.
func TestSessionCipher_Sizes(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			ad := make([]byte, 20)
			if sealed, seq, err := a.Seal(nil, make([]byte, sessionMaxMessageSize-len(ad)+1), ad); !errors.Is(err, errMessageTooLarge) || errors.Is(err, ErrNewKeyNeeded) || sealed != nil || seq != 0 {
				t.Fatalf("one byte over the bound: got %d bytes, sequence number %d, %v, want errMessageTooLarge", len(sealed), seq, err)
			}
			sealed, _, err := a.Seal(nil, make([]byte, sessionMaxMessageSize-len(ad)), ad)
			if err != nil {
				t.Fatal(err)
			}
			if seq := sealedSeq(sealed); seq != 1 {
				t.Fatalf("the refused message used a sequence number: got %d, want 1", seq)
			}
			// The bound's own error, not the AEAD's, which would reject the
			// message too.
			if _, _, err := b.Open(nil, append(slices.Clone(sealed), 0), ad); !errors.Is(err, errOpenTooLong) {
				t.Fatalf("one byte over the bound: got %v, want errOpenTooLong", err)
			}
			if _, _, err := b.Open(nil, sealed, ad); err != nil {
				t.Fatalf("at the bound: %v", err)
			}
		})
	}
}

// TestSessionCipher_SizeSumWraps checks that Seal and Open refuse a message
// and additional data of 1 GiB each: where an int has 32 bits, their lengths
// add up to a negative number, which would pass the limit as a sum. It runs
// only there, such as with GOARCH=386, as no two slices are that long
// together where an int has 64 bits; there, TestExceeds checks the comparison
// alone.
func TestSessionCipher_SizeSumWraps(t *testing.T) {
	t.Parallel()

	if math.MaxInt > math.MaxInt32 {
		t.Skip("the lengths of two slices wrap no int of 64 bits")
	}
	// One slice is both the message and the additional data. Neither call
	// reads it, so no memory backs it.
	huge := make([]byte, 1<<30)

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			if _, _, err := a.Seal(nil, huge, huge); !errors.Is(err, errMessageTooLarge) {
				t.Fatalf("Seal: got %v, want errMessageTooLarge", err)
			}
			if _, _, err := b.Open(nil, huge, huge); !errors.Is(err, errOpenTooLong) {
				t.Fatalf("Open: got %v, want errOpenTooLong", err)
			}
		})
	}
}

// TestExceeds checks that two lengths that together pass the limit are
// refused, also where their sum wraps, as that of two lengths of 1 GiB does
// on a 32-bit platform: a wrapped sum is negative, and would pass every limit.
func TestExceeds(t *testing.T) {
	t.Parallel()

	const limit = sessionMaxMessageSize
	for name, tc := range map[string]struct {
		a, b int
		want bool
	}{
		"both empty":            {0, 0, false},
		"first at the limit":    {limit, 0, false},
		"second at the limit":   {0, limit, false},
		"together at the limit": {limit - 20, 20, false},
		"together above":        {limit - 20, 21, true},
		"first above":           {limit + 1, 0, true},
		"second above":          {0, limit + 1, true},
		"sum wraps":             {math.MaxInt/2 + 1, math.MaxInt/2 + 1, true},
		"both the longest":      {math.MaxInt, math.MaxInt, true},
		"first is the longest":  {math.MaxInt, 0, true},
		"second is the longest": {0, math.MaxInt, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := exceeds(tc.a, tc.b, limit); got != tc.want {
				t.Errorf("exceeds(%d, %d, %d) = %t, want %t", tc.a, tc.b, limit, got, tc.want)
			}
		})
	}
}

// TestSessionCipher_KeyPeriods checks the change of keys: Seal moves to the
// next key at the first sequence number of a key period, and messages across
// the change open in any order. Each side clears the chain key once it has
// derived the next key period's key from it. The receiver moves to the next
// key only once a message under it authenticated, so that a forgery under it
// does not move the receiver to the next key period, and it never opens a
// message two key periods ahead, so that a forged sequence number cannot make
// it derive keys.
func TestSessionCipher_KeyPeriods(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			sa, sb := a.(*sessionCipher), b.(*sessionCipher)
			firstOfNext := sa.periodStart(1)
			setNextSealSeq(t, a, firstOfNext-2)
			sealChain, openChain := sa.secrets.sealChain, sb.secrets.openChain
			sealed := make([][]byte, 0, 4)
			for range 4 {
				msg, _, err := a.Seal(nil, []byte("m"), nil)
				if err != nil {
					t.Fatal(err)
				}
				sealed = append(sealed, msg)
			}
			if sa.sealKey.period != 1 || sealedSeq(sealed[2]) != firstOfNext {
				t.Fatalf("sealing in key period %d, message 2 has number %d", sa.sealKey.period, sealedSeq(sealed[2]))
			}
			if !allZero(sealChain) {
				t.Fatal("the sealer kept the chain key it derived the new key period from")
			}

			if _, _, err := b.Open(nil, flipped(sealed[3], len(sealed[3])-1), nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("forgery under the next key: got %v, want ErrDecryptionFailed", err)
			}
			if sb.openKey.period != 0 {
				t.Fatalf("a forgery moved the receiver to key period %d", sb.openKey.period)
			}
			if !allZero(openChain) {
				t.Fatal("the receiver kept the chain key it derived the next key period from")
			}

			// Two key periods ahead never opens.
			far := slices.Clone(sealed[0])
			binary.BigEndian.PutUint32(far, uint32(sa.periodStart(2))) //nolint:gosec // Below 2³².
			if _, _, err := b.Open(nil, far, nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("message two key periods ahead: got %v, want ErrDecryptionFailed", err)
			}

			for _, i := range []uint64{2, 0, 3, 1} {
				if _, seq, err := b.Open(nil, sealed[i], nil); err != nil || seq != firstOfNext-2+i {
					t.Fatalf("message %d: sequence number %d, %v", i, seq, err)
				}
			}
			if sb.openKey.period != 1 || sb.openPrev == nil {
				t.Fatalf("opening in key period %d, previous key kept: %t", sb.openKey.period, sb.openPrev != nil)
			}
		})
	}
}

// TestSessionCipher_SequenceNumberZero checks that Open refuses a message
// with the sequence number 0, which Seal gives to no message, for that
// reason and before it looks for a key: the key period of 0 is the last one,
// as the number before 0 wraps.
func TestSessionCipher_SequenceNumberZero(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, strict := range []bool{false, true} {
			t.Run(cipherTestCase(ct, strict), func(t *testing.T) {
				t.Parallel()

				a, b := newSessionPair(t, ct, strict)
				for name, pair := range map[string][2]SessionCipher{"a to b": {a, b}, "b to a": {b, a}} {
					sealed, _, err := pair[0].Seal(nil, []byte("m"), nil)
					if err != nil {
						t.Fatal(err)
					}
					clear(sealed[:SessionSeqSize])
					if _, _, err := pair[1].Open(nil, sealed, nil); !errors.Is(err, errOpenSeqZero) {
						t.Errorf("%s: got %v, want %v", name, err, errOpenSeqZero)
					}
				}
			})
		}
	}
}

// TestSessionCipher_ReplacedKeysBurned checks that a session burns a key once
// a change of key periods replaces it, so that a later compromise does not
// reveal the messages under it: Seal the key that it sealed with, and Open the
// previous key that a loose session still holds for late messages, when the
// next change comes before the replay window has passed that key.
func TestSessionCipher_ReplacedKeysBurned(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			sa, sb := a.(*sessionCipher), b.(*sessionCipher)
			seal := func(seq uint64) []byte {
				setNextSealSeq(t, a, seq)
				sealed, _, err := a.Seal(nil, []byte("m"), nil)
				if err != nil {
					t.Fatal(err)
				}
				return sealed
			}
			open := func(sealed []byte) {
				if _, _, err := b.Open(nil, sealed, nil); err != nil {
					t.Fatal(err)
				}
			}
			burned := func(key *sessionKey) bool {
				return key.aead == nil && allZero(key.iv[:])
			}

			// The last message of key period 0, and the first ones of the
			// key periods 1 and 2.
			sealKey := sa.sealKey
			last0, first1 := seal(sa.periodStart(1)-1), seal(sa.periodStart(1))
			if sa.sealKey.period != 1 || !burned(sealKey) {
				t.Fatalf("sealing in key period %d, key of period 0 burned: %t", sa.sealKey.period, burned(sealKey))
			}
			first2 := seal(sa.periodStart(2))

			openKey := sb.openKey
			open(last0)
			open(first1)
			if sb.openPrev != openKey || burned(openKey) {
				t.Fatal("test setup: the receiver must still hold the key of key period 0")
			}
			open(first2)
			if sb.openKey.period != 2 || !burned(openKey) {
				t.Fatalf("opening in key period %d, key of period 0 burned: %t", sb.openKey.period, burned(openKey))
			}
		})
	}
}

// TestSessionCipher_PreviousKeyBurned checks that the receiver keeps the
// previous key period's key only while its replay check can still accept a
// message under it, and then burns it, so that a later compromise does not
// reveal those messages: a loose session keeps it for messages that arrive
// late, until the highest accepted sequence number is 64 into the current
// period; a strict session, which accepts no older message, burns it at the
// first message of the current period.
func TestSessionCipher_PreviousKeyBurned(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, strict := range []bool{false, true} {
			t.Run(cipherTestCase(ct, strict), func(t *testing.T) {
				t.Parallel()

				a, b := newSessionPair(t, ct, strict)
				sb := b.(*sessionCipher)
				start := sb.periodStart(1)
				setNextSealSeq(t, a, start-1)
				sealed := make(map[uint64][]byte)
				for seq := start - 1; seq <= start+looseSequenceWindow; seq++ {
					msg, _, err := a.Seal(nil, []byte("m"), nil)
					if err != nil {
						t.Fatal(err)
					}
					sealed[seq] = msg
				}
				open := func(seq uint64) error {
					_, _, err := b.Open(nil, sealed[seq], nil)
					return err
				}

				if strict {
					if err := open(start - 1); err != nil {
						t.Fatal(err)
					}
					oldKey := sb.openKey
					if err := open(start); err != nil {
						t.Fatal(err)
					}
					if sb.openPrev != nil || oldKey.aead != nil {
						t.Fatal("a strict session kept the previous key after a message of the current period")
					}
					return
				}

				for seq := start; seq < start+looseSequenceWindow; seq++ {
					if err := open(seq); err != nil {
						t.Fatal(err)
					}
				}
				if sb.openPrev == nil {
					t.Fatal("previous key burned while its messages can still be accepted")
				}
				oldKey := sb.openPrev
				if err := open(start - 1); err != nil { // Late, within the window.
					t.Fatalf("late message under the previous key: %v", err)
				}
				if err := open(start + looseSequenceWindow); err != nil {
					t.Fatal(err)
				}
				if sb.openPrev != nil || oldKey.aead != nil {
					t.Fatal("previous key kept after the replay window passed it")
				}
			})
		}
	}
}

// TestSessionCipher_Numbering checks that the cipher numbers its messages 1,
// 2, 3 and so on, also across key periods, so that no number, and so no
// nonce, comes twice. Seal returns each message's number, whose low 32 bits
// start the message, and on error no message and sequence number 0, which no
// message has. Once it sealed the last number, Seal fails with
// ErrLimitReached from then on, without asking the counter again, which would
// wrap to numbers already used. Numbers that would skip a key period fail
// closed. Both errors match ErrNewKeyNeeded, so that the caller starts a new
// session.
func TestSessionCipher_Numbering(t *testing.T) {
	t.Parallel()

	seal := func(t *testing.T, s SessionCipher) (uint64, error) {
		t.Helper()
		sealed, seq, err := s.Seal(nil, []byte("m"), nil)
		switch {
		case err != nil && (sealed != nil || seq != 0):
			t.Fatalf("Seal failed with %v, but returned %x with sequence number %d", err, sealed, seq)
		case err == nil && sealedSeq(sealed) != seq&math.MaxUint32:
			t.Fatalf("Seal returned sequence number %d for a message that starts with %d", seq, sealedSeq(sealed))
		}
		return seq, err
	}
	for _, ct := range allCipherTypes {
		t.Run(ct.String()+"/across key periods", func(t *testing.T) {
			t.Parallel()

			a, _ := newSessionPair(t, ct, false)
			last := a.(*sessionCipher).periodStart(1) - 1
			for i, want := range []uint64{1, 2, 3, last, last + 1, last + 2} {
				if i == 3 {
					setNextSealSeq(t, a, last)
				}
				if seq, err := seal(t, a); err != nil || seq != want {
					t.Fatalf("message %d: sequence number %d, %v", want, seq, err)
				}
			}
		})

		t.Run(ct.String()+"/last number", func(t *testing.T) {
			t.Parallel()

			a, _ := newSessionPair(t, ct, false)
			sa := a.(*sessionCipher)
			setNextSealSeq(t, a, math.MaxUint64-1)
			sa.sealKey.period = sa.period(math.MaxUint64 - 1)
			for _, want := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
				if seq, err := seal(t, a); err != nil || seq != want {
					t.Fatalf("message %d: sequence number %d, %v", want, seq, err)
				}
			}
			for range 2 {
				if _, err := seal(t, a); !errors.Is(err, ErrLimitReached) || !errors.Is(err, ErrNewKeyNeeded) {
					t.Fatalf("after the last number: got %v, want ErrLimitReached and ErrNewKeyNeeded", err)
				}
			}
			if got := sa.seqChecker.(*LooseSequenceChecker).outSeq.Load(); got != math.MaxUint64 {
				t.Fatalf("the counter moved past the last number to %d", got)
			}
		})

		t.Run(ct.String()+"/skipped key period", func(t *testing.T) {
			t.Parallel()

			a, _ := newSessionPair(t, ct, false)
			setNextSealSeq(t, a, a.(*sessionCipher).periodStart(2))
			if _, err := seal(t, a); !errors.Is(err, ErrNewKeyNeeded) || errors.Is(err, ErrLimitReached) {
				t.Fatalf("a number that skips a key period: got %v, want ErrNewKeyNeeded", err)
			}
		})
	}
}

// TestSessionCipher_SingleUse checks that each of crop's key makers hands out
// the keys of a key context and party once, to one end of a session: a second
// sealer would reuse the first one's nonces, a second opener would accept its
// messages again, and the peer's end belongs to the peer's key maker. Other
// contexts, parties and cipher types stay possible, a refused cipher takes no
// keys, the key context and party are kept apart, and a key maker that cannot
// derive keys fails with its own error.
func TestSessionCipher_SingleUse(t *testing.T) {
	t.Parallel()

	for _, kmc := range allKeyMakers {
		for _, ct := range allCipherTypes {
			t.Run(fmt.Sprintf("%s/%s", kmc.kmt, ct), func(t *testing.T) {
				t.Parallel()

				km := newTestKeyMaker(t, kmc.kmt)
				otherType := CipherTypeChaCha20Poly1305
				if ct == otherType {
					otherType = CipherTypeAES256GCM
				}
				for _, tc := range []struct {
					name                   string
					ct                     CipherType
					keyContext, local, rem string
					reuse                  bool
				}{
					{"first", ct, "ctx", "a", "b", false},
					{"second sealer", ct, "ctx", "a", "c", true},
					{"second opener", ct, "ctx", "c", "b", true},
					{"the refused ciphers took no keys", ct, "ctx", "d", "c", false},
					{"the peer", ct, "ctx", "b", "a", true},
					{"other key context", ct, "ctx2", "a", "b", false},
					{"other cipher type", otherType, "ctx", "a", "b", false},
					{"joined alike 1", ct, "x y", "z", "w", false},
					{"joined alike 2", ct, "x", "y z", "w2", false},
				} {
					_, err := NewSessionCipher(tc.ct, km, tc.keyContext, tc.local, tc.rem, false)
					switch {
					case tc.reuse && !errors.Is(err, ErrCannotReuse):
						t.Errorf("%s: got %v, want ErrCannotReuse", tc.name, err)
					case !tc.reuse && err != nil:
						t.Errorf("%s: %v", tc.name, err)
					}
				}

				km.Burn()
				for range 2 {
					if _, err := NewSessionCipher(ct, km, "new", "a", "b", false); !errors.Is(err, ErrBurned) {
						t.Fatalf("from a burned key maker: got %v, want ErrBurned", err)
					}
				}
			})
		}
	}
}

// typedKeyMaker is a key maker that reports another type, as a caller's own
// KeyMaker implementation may.
type typedKeyMaker struct {
	KeyMaker

	kmt KeyMakerType
}

func (tkm typedKeyMaker) Type() KeyMakerType { return tkm.kmt }

// TestSessionCipher_Arguments checks that NewSessionCipher rejects a missing
// key maker, equal parties, which would let messages be reflected, and a key
// maker of a type crop does not know, whose key schedule it could not run.
func TestSessionCipher_Arguments(t *testing.T) {
	t.Parallel()

	km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
	for _, ct := range allCipherTypes {
		for name, tc := range map[string]struct {
			km     KeyMaker
			remote string
			want   error
		}{
			"nil key maker":          {nil, "b", errMissingKeyMaker},
			"equal parties":          {km, "a", errPartiesMustDiffer},
			"unknown key maker type": {typedKeyMaker{KeyMaker: km, kmt: "unknown"}, "b", nil},
		} {
			_, err := NewSessionCipher(ct, tc.km, "ctx", "a", tc.remote, false)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("%s %s: got %v, want %v", ct, name, err, tc.want)
			}
		}
		if _, err := NewStorageCipher(ct, nil, "ctx", 0); !errors.Is(err, errMissingKeyMaker) {
			t.Errorf("%s storage without key maker: got %v, want errMissingKeyMaker", ct, err)
		}
	}
}

// TestSessionCipher_ForeignKeyMaker checks that NewSessionCipher refuses a
// key maker that is not crop's, also one that wraps crop's or embeds it, and
// so has its registry, with ErrUnsupported: it cannot refuse a second cipher
// on the same keys through it, which would seal under the same nonces. The
// refusal takes no keys.
func TestSessionCipher_ForeignKeyMaker(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		km := newTestKeyMaker(t, KeyMakerTypeBLAKE3)
		for name, foreign := range map[string]KeyMaker{
			"wrapped":  struct{ KeyMaker }{km},
			"embedded": struct{ *BLAKE3KeyMaker }{km.(*BLAKE3KeyMaker)},
		} {
			for range 2 {
				_, err := NewSessionCipher(ct, foreign, "ctx", "a", "b", false)
				if !errors.Is(err, ErrUnsupported) || !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("%s: %s key maker: got %v, want ErrUnsupported", ct, name, err)
				}
			}
		}
		if _, err := NewSessionCipher(ct, km, "ctx", "a", "b", false); err != nil {
			t.Errorf("%s: the wrapped key maker itself: %v", ct, err)
		}
	}
}

// TestCipher_DerivationFailures checks that the ciphers fail closed when a key
// cannot be derived. No session starts from a key maker that fails, or that
// derives an all-zero chain key, which a cleared buffer holds; no storage
// cipher from a burned key maker, or one that derives an all-zero key. A session whose next key period's key
// cannot be derived fails every later Seal with an error that matches
// ErrNewKeyNeeded, and rejects the period's messages while it still opens the
// current one's. The AEADs refuse a key of the wrong
// size and an unknown type.
func TestCipher_DerivationFailures(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
			for name, tc := range map[string]struct {
				km   partyFailingKeyMaker
				want error
			}{
				"failing open chain key": {partyFailingKeyMaker{KeyMaker: km, failParty: ct.String() + " session b"}, ErrBurned},
				"zero seal chain key":    {partyFailingKeyMaker{KeyMaker: km, zeroParty: ct.String() + " session a"}, ErrZeroKey},
				"zero open chain key":    {partyFailingKeyMaker{KeyMaker: km, zeroParty: ct.String() + " session b"}, ErrZeroKey},
			} {
				if _, err := NewSessionCipher(ct, tc.km, "ctx", "a", "b", false); !errors.Is(err, tc.want) {
					t.Errorf("%s: got %v, want %v", name, err, tc.want)
				}
			}
			zeroStorage := partyFailingKeyMaker{KeyMaker: km, zeroParty: ct.String() + " storage"}
			if _, err := NewStorageCipher(ct, zeroStorage, "ctx", 0); !errors.Is(err, ErrZeroKey) {
				t.Errorf("storage from an all-zero key: got %v, want ErrZeroKey", err)
			}
			km.Burn()
			if _, err := NewStorageCipher(ct, km, "ctx", 0); !errors.Is(err, ErrBurned) {
				t.Errorf("storage from a burned key maker: got %v, want ErrBurned", err)
			}

			a, _ := newSessionPair(t, ct, false)
			c, d := newSessionPair(t, ct, false)
			clear(a.(*sessionCipher).secrets.sealChain)
			clear(d.(*sessionCipher).secrets.openChain)
			for _, s := range []SessionCipher{a, c} {
				setNextSealSeq(t, s, s.(*sessionCipher).periodStart(1)-1)
			}
			if _, _, err := a.Seal(nil, []byte("m"), nil); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if sealed, seq, err := a.Seal(nil, []byte("m"), nil); !errors.Is(err, ErrNewKeyNeeded) || sealed != nil || seq != 0 {
					t.Fatalf("without the key period's key: sealed %x with sequence number %d, %v", sealed, seq, err)
				}
			}
			current, _, err := c.Seal(nil, []byte("m"), nil)
			if err != nil {
				t.Fatal(err)
			}
			next, _, err := c.Seal(nil, []byte("m"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := d.Open(nil, next, nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("opened without the key period's key: %v", err)
			}
			if _, _, err := d.Open(nil, current, nil); err != nil {
				t.Fatalf("current key period: %v", err)
			}

			if _, err := ct.newAEAD(make([]byte, cipherKeySize-1)); err == nil {
				t.Error("newAEAD accepted a short key")
			}
		})
	}
	if _, err := CipherType("unknown").newAEAD(NewSecret(cipherKeySize)); err == nil {
		t.Error("newAEAD accepted an unknown cipher type")
	}
	if _, err := newCounterGCM(make([]byte, cipherKeySize-1)); err == nil {
		t.Error("newCounterGCM accepted a short key")
	}
	unknownKeyMaker := &sessionCipher{cipherType: CipherTypeAES256GCM, kmt: "unknown", gcmCounter: true}
	if _, _, err := unknownKeyMaker.periodKey(NewSecret(cipherChainSize), 0, true); err == nil {
		t.Error("periodKey accepted an unknown key maker type")
	}
}

// TestSessionCipher_ClearsChainKeys checks that the chain keys derived for a
// session are cleared in the slices that the key maker returned: once the
// cipher has derived its first keys from them, and when no cipher is made, as
// the other chain key cannot be derived or holds only zeros.
func TestSessionCipher_ClearsChainKeys(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for name, tc := range map[string]struct {
			failParty, zeroParty string
			keys                 int
			want                 error
		}{
			"cipher made":            {"", "", 2, nil},
			"failing open chain key": {ct.String() + " session b", "", 1, ErrBurned},
			"zero seal chain key":    {"", ct.String() + " session a", 2, ErrZeroKey},
		} {
			var keys [][]byte
			km := keyKeepingKeyMaker{
				KeyMaker: partyFailingKeyMaker{KeyMaker: newTestKeyMaker(t, KeyMakerTypeHKDFSHA512), failParty: tc.failParty, zeroParty: tc.zeroParty},
				keys:     &keys,
			}
			if _, err := NewSessionCipher(ct, km, "ctx", "a", "b", false); !errors.Is(err, tc.want) {
				t.Fatalf("%s, %s: got %v, want %v", ct, name, err, tc.want)
			}
			if !allCleared(keys, tc.keys) {
				t.Errorf("%s, %s: %d chain keys derived, want %d, all cleared", ct, name, len(keys), tc.keys)
			}
		}
	}
}

// TestSessionCipher_AllowListChange checks that a session made while its key
// maker type was allowed keeps changing key periods after the allow list drops
// that type, as every object made before a change keeps working, while a new
// session from a key maker of that type fails with ErrNotAllowed.
func TestSessionCipher_AllowListChange(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)

	for _, ct := range allCipherTypes {
		if err := SetAllowedAlgorithms(everyAlgorithm()...); err != nil {
			t.Fatal(err)
		}
		a, b := newSessionPair(t, ct, false)
		km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
		if err := SetAllowedAlgorithms(ct); err != nil {
			t.Fatal(err)
		}

		setNextSealSeq(t, a, a.(*sessionCipher).periodStart(1)-1)
		for range 2 {
			sealed, _, err := a.Seal(nil, []byte("m"), nil)
			if err != nil {
				t.Fatalf("%s: %v", ct, err)
			}
			if _, _, err := b.Open(nil, sealed, nil); err != nil {
				t.Fatalf("%s: %v", ct, err)
			}
		}
		if got := a.(*sessionCipher).sealKey.period; got != 1 {
			t.Fatalf("%s: sealing in key period %d", ct, got)
		}
		if _, err := NewSessionCipher(ct, km, "ctx", "a", "b", false); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("%s from a key maker of a refused type: got %v, want ErrNotAllowed", ct, err)
		}
	}
}

// TestSessionCipher_Burn checks that Burn makes the cipher unusable: Seal and
// Open fail with ErrBurned before any other check, Burn clears the chain keys
// and drops the keys, and a second Burn is harmless. Seal's ErrBurned does not
// match ErrNewKeyNeeded: the caller ended the session, and must not start a
// new one for it.
func TestSessionCipher_Burn(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			sa, sb := a.(*sessionCipher), b.(*sessionCipher)
			// Bring b to the state in which it holds the most: the previous
			// key period's key, the current one's, and the next one's with its
			// chain key, which a message under it made b derive.
			setNextSealSeq(t, a, sa.periodStart(1))
			sealed, _, err := a.Seal(nil, []byte("m"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.Open(nil, sealed, nil); err != nil {
				t.Fatal(err)
			}
			next := slices.Clone(sealed)
			binary.BigEndian.PutUint32(next, uint32(sa.periodStart(2))) //nolint:gosec // Below 2³².
			if _, _, err := b.Open(nil, next, nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("forgery under the next key: got %v, want ErrDecryptionFailed", err)
			}
			if sb.openPrev == nil || sb.openNext == nil || sb.secrets.openChain == nil {
				t.Fatal("the receiver holds no previous or next key")
			}
			chains := [][]byte{sa.secrets.sealChain, sa.secrets.openChain, sb.secrets.openChain}
			keys := []*sessionKey{sa.sealKey, sa.openKey, sb.openPrev, sb.openKey, sb.openNext}

			a.Burn()
			a.Burn()
			b.Burn()
			for _, chain := range chains {
				if !allZero(chain) {
					t.Fatal("Burn left a chain key")
				}
			}
			for _, key := range keys {
				if key.aead != nil || !allZero(key.iv[:]) {
					t.Fatal("Burn left a key")
				}
			}
			// With ChaCha20-Poly1305, they hold the IV XORed with a sequence
			// number.
			if !allZero(sa.secrets.sealNonce[:]) || !allZero(sb.secrets.openNonce[:]) {
				t.Fatal("Burn left a nonce")
			}
			if sealed, seq, err := a.Seal(nil, make([]byte, sessionMaxMessageSize+1), nil); !errors.Is(err, ErrBurned) || errors.Is(err, ErrNewKeyNeeded) || sealed != nil || seq != 0 {
				t.Fatalf("Seal: got %x with sequence number %d, %v, want ErrBurned", sealed, seq, err)
			}
			if _, _, err := b.Open(nil, sealed[:1], nil); !errors.Is(err, ErrBurned) {
				t.Fatalf("Open: got %v, want ErrBurned", err)
			}
		})
	}
}

// TestSessionCipher_Concurrent checks, under the race detector, that
// concurrent Seal calls get distinct sequence numbers, each returned with the
// message that carries it, and that Seal, Open and Burn on one cipher pair
// never race: every call either works or fails with ErrBurned or
// ErrDecryptionFailed.
func TestSessionCipher_Concurrent(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			a, b := newSessionPair(t, ct, false)
			const goroutines, perGoroutine = 8, 50
			var (
				wg     sync.WaitGroup
				lock   sync.Mutex
				seen   = make(map[uint64]bool)
				sealed [][]byte
			)
			for range goroutines {
				wg.Go(func() {
					for range perGoroutine {
						msg, seq, err := a.Seal(nil, []byte("m"), nil)
						if err != nil {
							t.Error(err)
							return
						}
						if sealedSeq(msg) != seq&math.MaxUint32 {
							t.Errorf("Seal returned sequence number %d with message %d", seq, sealedSeq(msg))
						}
						lock.Lock()
						if seen[seq] {
							t.Errorf("sequence number %d sealed twice", seq)
						}
						seen[seq] = true
						sealed = append(sealed, msg)
						lock.Unlock()
					}
				})
			}
			wg.Wait()
			if len(seen) != goroutines*perGoroutine {
				t.Fatalf("%d distinct sequence numbers, want %d", len(seen), goroutines*perGoroutine)
			}

			for i, msg := range sealed {
				wg.Go(func() {
					_, _, err := b.Open(nil, msg, nil)
					if err != nil && !errors.Is(err, ErrDecryptionFailed) && !errors.Is(err, ErrBurned) {
						t.Error(err)
					}
				})
				wg.Go(func() {
					if _, _, err := a.Seal(nil, []byte("m"), nil); err != nil && !errors.Is(err, ErrBurned) {
						t.Error(err)
					}
				})
				if i == len(sealed)/2 {
					wg.Go(a.Burn)
					wg.Go(b.Burn)
				}
			}
			wg.Wait()
		})
	}
}

// TestRestoreSeq checks that a full sequence number is restored from its low
// 32 bits as the one closest to the highest accepted plus one, across the
// 2³² boundaries in both directions and without overflowing at either end of
// the range.
func TestRestoreSeq(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		highest uint64
		low     uint32
		want    uint64
	}{
		{0, 1, 1},
		{0, 0, 0},
		{5, 3, 3},
		{5, 0xFFFF_FFFF, 0xFFFF_FFFF},
		{1<<32 - 2, 0xFFFF_FFFF, 1<<32 - 1},
		{1<<32 - 2, 1, 1<<32 + 1},
		{1<<32 + 5, 0xFFFF_FFF0, 1<<32 - 16},
		{1<<40 + 3, 7, 1<<40 + 7},
		{math.MaxUint64 - 10, 0xFFFF_FFFA, math.MaxUint64 - 5},
		{math.MaxUint64 - 10, 3, 0xFFFF_FFFF_0000_0003},
		{math.MaxUint64, 0, 0xFFFF_FFFF_0000_0000},
	} {
		if got := restoreSeq(tc.highest, tc.low); got != tc.want {
			t.Errorf("restoreSeq(%#x, %#x) = %#x, want %#x", tc.highest, tc.low, got, tc.want)
		}
	}
}

// TestRestoreSeq_Closest checks restoreSeq against what it promises, around
// every edge of its range: the number it returns has the given low 32 bits,
// and no other number with these bits is closer to the one after highest; of
// two that are half a window away, it is the higher one, as in RFC 9000, A.3.
// A number that is 2³² off opens no genuine message.
func TestRestoreSeq_Closest(t *testing.T) {
	t.Parallel()

	const window, halfWindow = 1 << 32, 1 << 31
	distance := func(a, b uint64) uint64 {
		return max(a, b) - min(a, b)
	}
	// near returns the numbers up to 3 from n that the range holds.
	near := func(n uint64) []uint64 {
		var numbers []uint64
		for d := range uint64(4) {
			if n >= d {
				numbers = append(numbers, n-d)
			}
			if d > 0 && n <= math.MaxUint64-d {
				numbers = append(numbers, n+d)
			}
		}
		return numbers
	}

	var checked int
	for _, edge := range []uint64{0, halfWindow, window, window + halfWindow, 2 * window, 1 << 40, 1 << 63, math.MaxUint64 - window, math.MaxUint64 - halfWindow, math.MaxUint64} {
		for _, highest := range near(edge) {
			next := highest
			if next < math.MaxUint64 {
				next++
			}
			// Low bits around those of the next number, around half a
			// window from them, and around both ends of the 32 bits.
			for _, anchor := range []uint64{next, next + halfWindow, 0, window - 1} {
				for _, n := range near(anchor & (window - 1)) {
					low := uint32(n & (window - 1))
					got := restoreSeq(highest, low)
					d := distance(got, next)
					switch {
					case got&(window-1) != uint64(low):
						t.Fatalf("restoreSeq(%#x, %#x) = %#x, with other low bits", highest, low, got)
					case got >= window && distance(got-window, next) < d,
						got <= math.MaxUint64-window && distance(got+window, next) <= d:
						t.Fatalf("restoreSeq(%#x, %#x) = %#x, which is not the closest to %#x, or the lower of two", highest, low, got, next)
					}
					checked++
				}
			}
		}
	}
	if checked < 1000 {
		t.Fatalf("checked %d inputs only", checked)
	}
}

// storageInFirst is how many bytes of data the first chunk of a stream
// without metadata holds: all but the metadata's length.
const storageInFirst = storageFirstChunkSize - storageInfoLengthSize

// storageSizes are data sizes around the chunk boundaries of a stream without
// metadata: empty, one byte, a full first chunk and a byte less or more, two
// full chunks and a byte more, and three and a half chunks.
var storageSizes = []int{0, 1, storageInFirst - 1, storageInFirst, storageInFirst + 1, storageInFirst + storageChunkSize, storageInFirst + storageChunkSize + 1, 3*storageChunkSize + storageChunkSize/2}

// storageSealedSize returns the size of the stream that seals size bytes of
// data with metadata of infoSize bytes encoded.
func storageSealedSize(size, infoSize int) int {
	plaintext := storageInfoLengthSize + infoSize + size
	// Counted with the header, which takes the place of plaintext in block 0,
	// every chunk but the last holds storageChunkSize bytes.
	chunks := (storageHeaderSize + plaintext + storageChunkSize - 1) / storageChunkSize
	return storageHeaderSize + chunks*storageChunkOverhead + plaintext
}

// encodedStorageInfo returns the encoding of the metadata, sealed at
// storageTestTime.
func encodedStorageInfo(tb testing.TB, info *StorageInfo) []byte {
	tb.Helper()

	encoded, err := encodeStorageInfo(info, storageTestTime)
	if err != nil {
		tb.Fatal(err)
	}
	return encoded
}

// TestStorageCipher_RoundTrip checks, for data around the chunk boundaries,
// that Open, the reader and the ReaderAt open what Seal sealed alike, also
// read a byte at a time, and that the ReaderAt reads ranges across chunks and
// at the end; that a stream without metadata has the format's size and opens
// with no metadata; that the writer writes the same stream however the data
// is written to it; and that sealing twice gives different streams, as the
// salts are random.
func TestStorageCipher_RoundTrip(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, size := range storageSizes {
			t.Run(fmt.Sprintf("%s/%d", ct, size), func(t *testing.T) {
				t.Parallel()

				sc := newStorageCipher(t, ct)
				if sc.Type() != ct {
					t.Fatalf("Type() = %s", sc.Type())
				}
				data, ad := storagePlaintext(size), []byte("item-1")
				sealed, err := sc.Seal(data, ad, nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(sealed) != storageSealedSize(size, 0) {
					t.Fatalf("sealed %d bytes into %d", size, len(sealed))
				}
				again, err := sc.Seal(data, ad, nil)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(sealed[:storageHeaderSize], again[:storageHeaderSize]) {
					t.Fatal("sealing twice gave the same header")
				}

				opened, info, err := openStorageEvery(t, sc, sealed, ad)
				if err != nil || !bytes.Equal(opened, data) {
					t.Fatalf("opened %d bytes, %v", len(opened), err)
				}
				if info != nil {
					t.Fatalf("opened metadata %+v, want none", info)
				}
				r, err := sc.NewReader(iotest.OneByteReader(bytes.NewReader(sealed)), ad)
				if err != nil {
					t.Fatal(err)
				}
				if read, err := io.ReadAll(iotest.OneByteReader(r)); err != nil || !bytes.Equal(read, data) {
					t.Fatalf("read a byte at a time: %d bytes, %v", len(read), err)
				}

				checkStorageWriterPieces(t, ct, data, ad)

				ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), ad)
				if err != nil || ra.Size() != int64(size) {
					t.Fatalf("NewReaderAt: %v", err)
				}
				checkStorageReadAt(t, ra, data)
			})
		}
	}
}

// checkStorageWriterPieces checks that the writer seals the same stream,
// whatever pieces the data is written to it in.
func checkStorageWriterPieces(t *testing.T, ct CipherType, data, ad []byte) {
	t.Helper()

	want, err := fixStorageCipher(newStorageCipher(t, ct)).Seal(data, ad, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, piece := range []int{1, 1000, storageChunkSize + 7} {
		var buf bytes.Buffer
		w, err := fixStorageCipher(newStorageCipher(t, ct)).NewWriter(&buf, ad, nil)
		if err != nil {
			t.Fatal(err)
		}
		for rest := data; len(rest) > 0; rest = rest[min(piece, len(rest)):] {
			if n, err := w.Write(rest[:min(piece, len(rest))]); err != nil || n != min(piece, len(rest)) {
				t.Fatalf("Write: %d, %v", n, err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("writer with pieces of %d bytes wrote another stream than Seal", piece)
		}
	}
}

// checkStorageReadAt checks that the ReaderAt of the data of a stream without
// metadata reads ranges at its start, across the end of the first chunk, and
// at and past its end, and refuses a negative offset.
func checkStorageReadAt(t *testing.T, ra StorageReaderAt, data []byte) {
	t.Helper()

	n := int64(len(data))
	for _, rng := range [][2]int64{{0, 0}, {0, 10}, {storageInFirst - 3, 7}, {n - 1, 1}, {n - 1, 2}, {n, 0}, {n, 1}, {n + 1, 1}, {math.MaxInt64, 1}} {
		off, l := rng[0], rng[1]
		if off < 0 {
			continue
		}
		buf := make([]byte, l)
		got, err := ra.ReadAt(buf, off)
		want := max(0, min(l, n-off))
		switch {
		case int64(got) != want || !bytes.Equal(buf[:got], data[min(off, n):min(off, n)+want]):
			t.Fatalf("ReadAt(%d bytes at %d) read %d bytes, want %d", l, off, got, want)
		case want < l && !errors.Is(err, io.EOF), want == l && err != nil:
			t.Fatalf("ReadAt(%d bytes at %d): %v", l, off, err)
		}
	}
	if _, err := ra.ReadAt(make([]byte, 1), -1); err == nil {
		t.Fatal("ReadAt at a negative offset succeeded")
	}
}

// largestStorageInfo returns metadata whose encoding has the largest size, so
// that it and its length fill the first chunk.
func largestStorageInfo(tb testing.TB) *StorageInfo {
	tb.Helper()

	info := &StorageInfo{Created: storageTestTime, Custom: map[string]string{"k": strings.Repeat("v", 1000)}}
	info.Custom["k"] = strings.Repeat("v", 1000+storageMaxInfoSize-len(encodedStorageInfo(tb, info)))
	if len(encodedStorageInfo(tb, info)) != storageMaxInfoSize {
		tb.Fatal("no metadata of the largest size")
	}
	return info
}

// TestStorageCipher_Info checks that every opener returns the metadata that
// was sealed, with times in UTC, as copies that share no memory with the
// reader; that a nil *StorageInfo seals no metadata and opens as nil; that a
// zero creation time of metadata becomes the time of sealing, without
// changing the caller's metadata, and that a zero modification time stays
// zero; that sealing the metadata that a stream opened with seals it again,
// none included; and that metadata of the largest size seals and opens, as
// the first chunk holds it.
func TestStorageCipher_Info(t *testing.T) {
	t.Parallel()

	full := &StorageInfo{
		Created:  time.Date(2025, 3, 1, 10, 0, 0, 1, time.FixedZone("CET", 3600)),
		Modified: time.Date(1960, 1, 2, 3, 4, 5, 6, time.UTC),
		Name:     "Bericht für März.txt",
		Path:     "/home/user/Dokumente/Bericht für März.txt",
		Hash:     BLAKE3,
		Digest:   BLAKE3.Digest([]byte("crop storage vector")),
		Custom:   map[string]string{"owner": "alice", "": "empty key"},
	}
	wantFull := *full
	wantFull.Created = full.Created.UTC()
	modified := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	largest := largestStorageInfo(t)

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := fixStorageCipher(newStorageCipher(t, ct))
			data, ad := storagePlaintext(100), []byte("item-1")
			for name, tc := range map[string]struct {
				info, want *StorageInfo
			}{
				"none":          {nil, nil},
				"zero":          {&StorageInfo{}, &StorageInfo{Created: storageTestTime}},
				"modified only": {&StorageInfo{Modified: modified}, &StorageInfo{Created: storageTestTime, Modified: modified}},
				"every field":   {full, &wantFull},
				"largest":       {largest, largest},
			} {
				callers := tc.info.clone()
				sealed, err := sc.Seal(data, ad, tc.info)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !reflect.DeepEqual(tc.info, callers) {
					t.Fatalf("%s: Seal changed the caller's metadata", name)
				}
				opened, info, err := openStorageEvery(t, sc, sealed, ad)
				if err != nil || !bytes.Equal(opened, data) {
					t.Fatalf("%s: opened %d bytes, %v", name, len(opened), err)
				}
				if !reflect.DeepEqual(info, tc.want) {
					t.Fatalf("%s: opened metadata\n%+v\nwant\n%+v", name, info, tc.want)
				}
				resealed, err := sc.Seal(data, ad, info)
				if err != nil {
					t.Fatal(err)
				}
				if _, again, err := sc.Open(resealed, ad); err != nil || !reflect.DeepEqual(again, info) {
					t.Fatalf("%s: sealed again, opened metadata %+v, %v", name, again, err)
				}
			}

			clocked := newStorageCipher(t, ct)
			before := time.Now()
			sealed, err := clocked.Seal(data, ad, &StorageInfo{})
			if err != nil {
				t.Fatal(err)
			}
			after := time.Now()
			if _, info, err := clocked.Open(sealed, ad); err != nil || info == nil || info.Created.Before(before) || info.Created.After(after) {
				t.Fatalf("metadata %+v, sealed between %s and %s: %v", info, before, after, err)
			}

			// The metadata that the readers return are copies.
			sealed, err = sc.Seal(data, ad, full)
			if err != nil {
				t.Fatal(err)
			}
			r, err := sc.NewReader(bytes.NewReader(sealed), ad)
			if err != nil {
				t.Fatal(err)
			}
			ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), ad)
			if err != nil {
				t.Fatal(err)
			}
			for _, infoOf := range []func() *StorageInfo{r.Info, ra.Info} {
				info := infoOf()
				info.Digest[0] ^= 1
				info.Custom["owner"] = "mallory"
				if !reflect.DeepEqual(infoOf(), &wantFull) {
					t.Fatal("changing the returned metadata changed the reader's")
				}
			}
		})
	}
}

// TestStorageCipher_InvalidInfo checks that Seal and NewWriter refuse
// metadata that StorageInfo does not allow, and write nothing: a name that is
// not a file name, which a program that writes the data under its name would
// write elsewhere with; text that is not UTF-8; a digest without its hash, of
// an unknown hash, of a hash named as before v0.4.0 or of another size; times
// that Unix nanoseconds do not hold; and metadata that does not fit into the
// first chunk. Their errors do not quote the metadata, which is as
// confidential as the data.
func TestStorageCipher_InvalidInfo(t *testing.T) {
	t.Parallel()

	tooLarge := largestStorageInfo(t)
	tooLarge.Custom["k"] += "v"
	// What fits without compression leaves no room for data with it.
	tooLargeToCompress := largestStorageInfo(t)
	tooLargeToCompress.Custom["k"] = tooLargeToCompress.Custom["k"][:len(tooLargeToCompress.Custom["k"])-100]
	for name, info := range map[string]*StorageInfo{
		"name with a slash":         {Name: "a/b"},
		"name with a backslash":     {Name: `a\b`},
		"name .":                    {Name: "."},
		"name ..":                   {Name: ".."},
		"name with a NUL byte":      {Name: "a\x00b"},
		"name not UTF-8":            {Name: "\xff"},
		"path not UTF-8":            {Path: "/home/\xff"},
		"digest without hash":       {Digest: make([]byte, 32)},
		"hash without digest":       {Hash: BLAKE3},
		"unknown hash":              {Hash: "MD5", Digest: make([]byte, 16)},
		"hash named as before":      {Hash: "SHA2_256", Digest: make([]byte, 32)},
		"digest of another size":    {Hash: SHA256, Digest: make([]byte, 31)},
		"custom key not UTF-8":      {Custom: map[string]string{"\xff": "v"}},
		"custom value not UTF-8":    {Custom: map[string]string{"k": "\xff"}},
		"created before 1678":       {Created: time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)},
		"modified after 2262":       {Modified: time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)},
		"larger than a chunk holds": tooLarge,
		"unknown compression":       {Compression: "zstd"},
		"compression in lower case": {Compression: "deflate"},
		"too large with DEFLATE":    tooLargeToCompress.withCompression(CompressionTypeDeflate),
		"too large with auto":       tooLargeToCompress.withCompression(CompressionTypeAuto),
		"too large either way":      tooLarge.withCompression(CompressionTypeAuto),
	} {
		sc := newStorageCipher(t, CipherTypeAES256GCM)
		if _, err := sc.Seal(nil, nil, info); !errors.Is(err, errInvalidStorageInfo) {
			t.Errorf("%s: Seal: got %v, want errInvalidStorageInfo", name, err)
		}
		var buf bytes.Buffer
		if _, err := sc.NewWriter(&buf, nil, info); !errors.Is(err, errInvalidStorageInfo) || buf.Len() > 0 {
			t.Errorf("%s: NewWriter wrote %d bytes: got %v, want errInvalidStorageInfo", name, buf.Len(), err)
		}
	}

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	for _, info := range []*StorageInfo{
		{Name: "secret/name"},
		{Name: "secret", Created: time.Date(1600, 1, 2, 3, 4, 5, 0, time.UTC)},
		{Hash: "secret", Digest: make([]byte, 16)},
		{Compression: "secret"},
	} {
		_, err := sc.Seal(nil, nil, info)
		if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "1600") {
			t.Errorf("Seal of %+v: error quotes the metadata: %v", info, err)
		}
	}
}

// TestStorageCipher_SealedInfo checks that every opener rejects a stream whose
// metadata no writer seals, even when the stream's key sealed it: a length
// past the chunk; an encoding that is not CBOR, has trailing bytes, is not
// the deterministic one, has unknown or duplicate keys or tags; and metadata
// without a creation time or that StorageInfo does not allow. It also opens
// the hand-made encoding of a valid one, so that the rejections are not the
// encodings' fault, and a stream without metadata.
func TestStorageCipher_SealedInfo(t *testing.T) {
	t.Parallel()

	const (
		created = "67" + "63726561746564" // "created"
		name    = "64" + "6e616d65"       // "name"
		path    = "64" + "70617468"       // "path"
		digest  = "66" + "646967657374"   // "digest"
		hash    = "64" + "68617368"       // "hash"
	)
	sc := newStorageCipher(t, CipherTypeChaCha20Poly1305)
	ad := []byte("item-1")
	open := func(chunk []byte) ([]byte, *StorageInfo, error) {
		return openStorageEvery(t, sc, sealStorageChunks(t, sc, ad, chunk), ad)
	}

	for encoded, want := range map[string]*StorageInfo{
		"a1" + created + "01": {Created: time.Unix(0, 1).UTC()},
		"":                    nil,
	} {
		data, info, err := open(storageFirstChunk(mustHex(t, encoded), []byte("data")))
		if err != nil || string(data) != "data" || !reflect.DeepEqual(info, want) {
			t.Fatalf("metadata %q opened %q, %+v, %v", encoded, data, info, err)
		}
	}

	for name, chunk := range map[string][]byte{
		"one byte":              {0},
		"length past the chunk": slices.Concat([]byte{0xff, 0xff}, mustHex(t, "a1"+created+"01")),
		"not CBOR":              storageFirstChunk([]byte{0xff}, nil),
		"trailing byte":         storageFirstChunk(mustHex(t, "a1"+created+"01"+"00"), nil),
		"no creation time":      storageFirstChunk(mustHex(t, "a0"), nil),
		"null creation time":    storageFirstChunk(mustHex(t, "a1"+created+"f6"), nil),
		"unknown key":           storageFirstChunk(mustHex(t, "a2"+"6178"+"01"+created+"01"), nil),
		"duplicate key":         storageFirstChunk(mustHex(t, "a2"+created+"01"+created+"02"), nil),
		"overlong integer":      storageFirstChunk(mustHex(t, "a1"+created+"1801"), nil),
		"indefinite map":        storageFirstChunk(mustHex(t, "bf"+created+"01"+"ff"), nil),
		"tag":                   storageFirstChunk(mustHex(t, "a1"+created+"c101"), nil),
		"keys out of order":     storageFirstChunk(mustHex(t, "a2"+created+"01"+name+"6161"), nil),
		"empty path":            storageFirstChunk(mustHex(t, "a2"+path+"60"+created+"01"), nil),
		"path as bytes":         storageFirstChunk(mustHex(t, "a2"+path+"4161"+created+"01"), nil),
		"path not UTF-8":        storageFirstChunk(mustHex(t, "a2"+path+"61ff"+created+"01"), nil),
		"name with a slash":     storageFirstChunk(mustHex(t, "a2"+name+"63612f62"+created+"01"), nil),
		"name not UTF-8":        storageFirstChunk(mustHex(t, "a2"+name+"61ff"+created+"01"), nil),
		"digest without hash":   storageFirstChunk(mustHex(t, "a2"+digest+"4100"+created+"01"), nil),
		"hash named as before": storageFirstChunk(mustHex(t, "a3"+hash+"68"+hex.EncodeToString([]byte("SHA2_256"))+
			digest+"5820"+strings.Repeat("00", 32)+created+"01"), nil),
	} {
		if _, _, err := open(chunk); !errors.Is(err, errStorageInfo) {
			t.Errorf("%s: got %v, want errStorageInfo", name, err)
		}
	}
}

// TestStorageCipher_KeyID checks that a stream carries the key ID of the
// cipher that sealed it, which StorageVersion reads; that a cipher refuses a
// stream with another key ID, even with the same key, so that a program that
// picked the wrong key learns so; and that the key ID is authenticated: a
// stream whose ID was changed to the opening cipher's does not open.
func TestStorageCipher_KeyID(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
			ciphers := make(map[uint8]StorageCipher)
			for _, id := range []uint8{1, 2, 255} {
				sc, err := NewStorageCipher(ct, km, "test storage", id)
				if err != nil {
					t.Fatal(err)
				}
				ciphers[id] = sc
			}
			ad := []byte("item-1")
			sealed, err := ciphers[2].Seal([]byte("data"), ad, nil)
			if err != nil {
				t.Fatal(err)
			}
			if version, id, err := StorageVersion(sealed); version != storageVersion || id != 2 || err != nil {
				t.Fatalf("StorageVersion: %d, %d, %v", version, id, err)
			}
			if data, _, err := openStorageEvery(t, ciphers[2], sealed, ad); err != nil || string(data) != "data" {
				t.Fatalf("opened %q, %v", data, err)
			}
			for _, id := range []uint8{1, 255} {
				if _, _, err := openStorageEvery(t, ciphers[id], sealed, ad); !errors.Is(err, errStorageKeyID) || !errors.Is(err, ErrDecryptionFailed) {
					t.Errorf("key ID %d: got %v, want errStorageKeyID", id, err)
				}
			}
			relabeled := slices.Clone(sealed)
			relabeled[1] = 1
			if _, _, err := openStorageEvery(t, ciphers[1], relabeled, ad); !errors.Is(err, errStorageChunk) {
				t.Errorf("stream relabeled to key ID 1: got %v, want errStorageChunk", err)
			}
		})
	}
}

// TestStorageVersion checks that StorageVersion reads the version and key ID
// of a stream from its first two bytes, also of a stream cut after them, and
// fails for fewer bytes and for a version that crop does not read, whose
// version it still returns.
func TestStorageVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		sealed      []byte
		version, id uint8
		ok          bool
	}{
		{nil, 0, 0, false},
		{[]byte{storageVersion}, 0, 0, false},
		{[]byte{storageVersion, 9}, storageVersion, 9, true},
		{[]byte{2, 9, 0}, 2, 0, false},
		{[]byte{0, 0}, 0, 0, false},
	} {
		version, id, err := StorageVersion(tc.sealed)
		if version != tc.version || id != tc.id || (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrDecryptionFailed) {
			t.Errorf("StorageVersion(%x): %d, %d, %v", tc.sealed, version, id, err)
		}
	}
}

// TestStorageCipher_EmptyData checks that a stream of empty data, as of a
// lock file, is the header and one chunk, which holds the metadata, whether
// Seal seals it or a writer that is closed without writes; and that every
// opener opens it as no data and its metadata, a ReaderAt of size 0.
func TestStorageCipher_EmptyData(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := fixStorageCipher(newStorageCipher(t, ct))
			for _, info := range []*StorageInfo{nil, {Created: storageTestTime, Name: "index.lock"}} {
				size := storageHeaderSize + storageChunkOverhead + storageInfoLengthSize + len(encodedStorageInfo(t, info))
				sealed, err := sc.Seal(nil, []byte("lock"), info)
				if err != nil || len(sealed) != size {
					t.Fatalf("sealed empty data into %d bytes, want %d: %v", len(sealed), size, err)
				}
				var buf bytes.Buffer
				w, err := sc.NewWriter(&buf, []byte("lock"), info)
				if err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil || buf.Len() != size {
					t.Fatalf("writer wrote %d bytes, want %d: %v", buf.Len(), size, err)
				}
				for _, stream := range [][]byte{sealed, buf.Bytes()} {
					data, opened, err := openStorageEvery(t, sc, stream, []byte("lock"))
					if err != nil || len(data) != 0 || !reflect.DeepEqual(opened, info) {
						t.Fatalf("opened %d bytes, %+v, %v", len(data), opened, err)
					}
				}
				ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), []byte("lock"))
				if err != nil || ra.Size() != 0 {
					t.Fatalf("NewReaderAt: %v", err)
				}
				if n, err := ra.ReadAt(make([]byte, 1), 0); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("ReadAt: %d, %v", n, err)
				}
			}
		})
	}
}

// TestStorageCipher_Tamper checks that Open, the reader and the ReaderAt
// reject every changed stream with ErrDecryptionFailed: other additional data,
// so that sealed items cannot be swapped; a changed version, key ID, salt,
// nonce, ciphertext or tag; chunks swapped, dropped or repeated; a stream cut
// at a chunk boundary, inside a chunk or inside the header, or extended by a
// byte or a chunk; and a stream that ends in an empty chunk after a full one,
// which the writers never make, sealed with the stream's own key.
func TestStorageCipher_Tamper(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			ad := []byte("item-1")
			sealed, err := sc.Seal(storagePlaintext(3*storageChunkSize+100), ad, nil)
			if err != nil {
				t.Fatal(err)
			}
			header := sealed[:storageHeaderSize]
			chunk := func(i int) []byte {
				block := i * storageBlockSize
				return sealed[max(block, storageHeaderSize):min(block+storageBlockSize, len(sealed))]
			}
			encoded := encodedStorageInfo(t, nil)
			full := storageFirstChunk(encoded, storagePlaintext(storageFirstChunkSize-storageInfoLengthSize-len(encoded)))

			for name, tc := range map[string]struct {
				sealed, ad []byte
			}{
				"other additional data":             {sealed, []byte("item-2")},
				"version":                           {flipped(sealed, 0), ad},
				"key ID":                            {flipped(sealed, 1), ad},
				"salt":                              {flipped(sealed, 2), ad},
				"nonce":                             {flipped(sealed, storageHeaderSize), ad},
				"ciphertext":                        {flipped(sealed, storageHeaderSize+cipherNonceSize), ad},
				"tag":                               {flipped(sealed, storageBlockSize-1), ad},
				"tag of the last chunk":             {flipped(sealed, len(sealed)-1), ad},
				"chunks swapped":                    {slices.Concat(header, chunk(0), chunk(2), chunk(1), chunk(3)), ad},
				"chunk dropped":                     {slices.Concat(header, chunk(0), chunk(2), chunk(3)), ad},
				"chunk repeated":                    {slices.Concat(header, chunk(0), chunk(1), chunk(1), chunk(2), chunk(3)), ad},
				"cut at a chunk boundary":           {slices.Concat(header, chunk(0), chunk(1), chunk(2)), ad},
				"cut inside a chunk":                {sealed[:len(sealed)-1], ad},
				"cut inside the header":             {sealed[:storageHeaderSize-1], ad},
				"header only":                       {header, ad},
				"extended by a byte":                {slices.Concat(sealed, []byte{0}), ad},
				"extended by a chunk":               {slices.Concat(sealed, chunk(1)), ad},
				"empty last chunk after a full one": {sealStorageChunks(t, sc, ad, full, nil), ad},
				"empty":                             {nil, ad},
			} {
				if _, _, err := openStorageEvery(t, sc, tc.sealed, tc.ad); !errors.Is(err, ErrDecryptionFailed) {
					t.Errorf("%s: got %v, want ErrDecryptionFailed", name, err)
				}
			}
			if _, _, err := openStorageEvery(t, sc, sealStorageChunks(t, sc, ad, full), ad); err != nil {
				t.Errorf("the full first chunk alone: %v", err)
			}
		})
	}
}

// TestStorageCipher_PartialReads checks that NewReader and NewReaderAt
// authenticate the first chunk, which holds the metadata, before they return,
// and NewReaderAt the last chunk too, which authenticates the size; that the
// reader returns the data of the chunks before a changed one, which it
// authenticated, and none of the changed chunk's, and that its error is final;
// and that the ReaderAt reads the authentic chunks of a stream with a changed
// one, and fails on the changed one, also when the source is shorter than the
// size.
func TestStorageCipher_PartialReads(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			data, ad := storagePlaintext(2*storageChunkSize+100), []byte("item-1")
			sealed, err := sc.Seal(data, ad, nil)
			if err != nil {
				t.Fatal(err)
			}
			first := flipped(sealed, storageHeaderSize+cipherNonceSize)
			second := flipped(sealed, storageBlockSize+cipherNonceSize)

			if _, err := sc.NewReader(bytes.NewReader(first), ad); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("NewReader with a changed first chunk: %v", err)
			}
			if _, err := sc.NewReaderAt(bytes.NewReader(first), int64(len(first)), ad); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("NewReaderAt with a changed first chunk: %v", err)
			}
			if _, err := sc.NewReaderAt(bytes.NewReader(flipped(sealed, len(sealed)-1)), int64(len(sealed)), ad); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("NewReaderAt with a changed last chunk: %v", err)
			}
			if _, err := sc.NewReaderAt(bytes.NewReader(sealed[:len(sealed)-10]), int64(len(sealed)), ad); !errors.Is(err, errStorageTruncated) {
				t.Fatalf("NewReaderAt of a source shorter than the size: %v", err)
			}

			r, err := sc.NewReader(bytes.NewReader(second), ad)
			if err != nil {
				t.Fatal(err)
			}
			read, err := io.ReadAll(r)
			if !errors.Is(err, ErrDecryptionFailed) || !bytes.Equal(read, data[:storageInFirst]) {
				t.Fatalf("read %d bytes before %v, want the first chunk's", len(read), err)
			}
			if n, err := r.Read(make([]byte, 1)); n != 0 || !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("read after the error: %d, %v", n, err)
			}

			ra, err := sc.NewReaderAt(bytes.NewReader(second), int64(len(second)), ad)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 10)
			if n, err := ra.ReadAt(buf, 5); n != 10 || err != nil || !bytes.Equal(buf, data[5:15]) {
				t.Fatalf("ReadAt in the first chunk: %d, %v", n, err)
			}
			if n, err := ra.ReadAt(buf, storageInFirst-5); n != 5 || !errors.Is(err, ErrDecryptionFailed) || !bytes.Equal(buf[:5], data[storageInFirst-5:storageInFirst]) {
				t.Fatalf("ReadAt into the changed chunk: %d, %v", n, err)
			}
		})
	}
}

// failingReaderAt is an io.ReaderAt that fails the test if it is read.
type failingReaderAt struct{ t *testing.T }

func (f failingReaderAt) ReadAt([]byte, int64) (int, error) {
	f.t.Error("read a stream whose size no stream has")
	return 0, io.EOF
}

// TestStorageCipher_Blocks checks that a stream is made of blocks of 64 KiB:
// data that fills k blocks seals to k × 64 KiB, a byte more starts block k,
// and block i starts with chunk i's nonce, which ends in its index, so that
// programs can read the blocks at offsets aligned to disk sectors. Its
// cipher seals with counter nonces, also in Go's FIPS 140 mode, as only
// those show the index.
func TestStorageCipher_Blocks(t *testing.T) {
	t.Parallel()

	const block = 64 << 10
	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := fixStorageCipher(newStorageCipher(t, ct))
			for blocks := 1; blocks <= 3; blocks++ {
				for _, more := range []int{0, 1} {
					sealed, err := sc.Seal(storagePlaintext(storageInFirst+(blocks-1)*storageChunkSize+more), nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					want := blocks * block
					if more > 0 {
						want += storageChunkOverhead + 1
					}
					if len(sealed) != want {
						t.Fatalf("%d full blocks and %d bytes more sealed into %d bytes, want %d", blocks, more, len(sealed), want)
					}
					prefix := sealed[storageHeaderSize : storageHeaderSize+storageNoncePrefixSize]
					for i := 1; i < blocks+more; i++ {
						nonce := sealed[i*block : i*block+cipherNonceSize]
						if !bytes.Equal(nonce[:storageNoncePrefixSize], prefix) || binary.BigEndian.Uint32(nonce[storageNoncePrefixSize:]) != uint32(i) {
							t.Fatalf("block %d of %d full blocks and %d bytes more starts with %x, not chunk %d's nonce", i, blocks, more, nonce, i)
						}
					}
				}
			}
		})
	}
}

// TestStorageCipher_Limits checks the bound of 2³² chunks, which keeps chunk
// indexes from repeating: the writer refuses a chunk past the last index, but
// seals the last index; the reader refuses a chunk past it; and NewReaderAt
// refuses a size past it, as it refuses every size that no stream has, before
// it reads anything.
func TestStorageCipher_Limits(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		size int64
		ok   bool
	}{
		{-1, false},
		{0, false},
		{storageHeaderSize + storageChunkOverhead, false},
		{storageHeaderSize + storageChunkOverhead + 1, true},
		{storageBlockSize, true},
		{storageBlockSize + storageChunkOverhead, false},
		{storageBlockSize + storageChunkOverhead + 1, true},
		{storageMaxChunks * storageBlockSize, true},
		{storageMaxChunks*storageBlockSize + storageChunkOverhead + 1, false},
		{math.MaxInt64, false},
	} {
		if _, _, ok := storageLayout(tc.size); ok != tc.ok {
			t.Errorf("storageLayout(%d): %t, want %t", tc.size, ok, tc.ok)
		}
	}

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			for _, more := range []bool{false, true} {
				w, err := sc.NewWriter(io.Discard, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				sw := w.(*storageWriter)
				sw.index = storageMaxChunks - 1
				data := storagePlaintext(storageChunkSize - len(sw.secrets.chunk))
				if more {
					data = append(data, 0)
				}
				_, err = w.Write(data)
				if err == nil {
					err = w.Close()
				}
				if more != errors.Is(err, errMessageTooLarge) || !more && err != nil {
					t.Fatalf("a chunk at the last index, more: %t: %v", more, err)
				}
			}

			sealed, err := sc.Seal(storagePlaintext(storageChunkSize), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			r, err := sc.NewReader(bytes.NewReader(sealed), nil)
			if err != nil {
				t.Fatal(err)
			}
			r.(*storageReader).index = storageMaxChunks
			if _, err := io.ReadAll(r); !errors.Is(err, errStorageFormat) {
				t.Fatalf("a chunk past the last index: %v", err)
			}

			if _, err := sc.NewReaderAt(failingReaderAt{t}, storageMaxChunks*storageBlockSize+storageChunkOverhead+1, nil); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("NewReaderAt past the last index: %v", err)
			}
		})
	}
}

// TestStorageCipher_Burn checks that after Burn every method fails with
// ErrBurned before any other check, and so do the readers and ReaderAts made
// before, at their next call, whatever they returned before: the reader that
// holds the data of an open chunk, which it clears, and the one that reached
// io.EOF; and that Burn clears the key material.
func TestStorageCipher_Burn(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			data := storagePlaintext(storageChunkSize + 1)
			sealed, err := sc.Seal(data, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			r, err := sc.NewReader(bytes.NewReader(sealed), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			ended, err := sc.NewReader(bytes.NewReader(sealed), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadAll(ended); err != nil {
				t.Fatal(err)
			}
			ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
			if err != nil {
				t.Fatal(err)
			}
			keys := sc.(*storageCipher).streamKeys

			sc.Burn()
			sc.Burn()
			if _, err := keys.DeriveKey("ctx", "party", cipherKeySize); !errors.Is(err, ErrBurned) {
				t.Fatalf("key material left after Burn: %v", err)
			}
			if _, err := sc.Seal(nil, nil, nil); !errors.Is(err, ErrBurned) {
				t.Errorf("Seal: got %v, want ErrBurned", err)
			}
			if _, _, err := sc.Open(nil, nil); !errors.Is(err, ErrBurned) {
				t.Errorf("Open: got %v, want ErrBurned", err)
			}
			if _, err := sc.NewWriter(nil, nil, nil); !errors.Is(err, ErrBurned) {
				t.Errorf("NewWriter: got %v, want ErrBurned", err)
			}
			if _, err := sc.NewReader(nil, nil); !errors.Is(err, ErrBurned) {
				t.Errorf("NewReader: got %v, want ErrBurned", err)
			}
			if _, err := sc.NewReaderAt(nil, 0, nil); !errors.Is(err, ErrBurned) {
				t.Errorf("NewReaderAt: got %v, want ErrBurned", err)
			}
			if _, err := ended.Read(make([]byte, 1)); !errors.Is(err, ErrBurned) {
				t.Errorf("reader at io.EOF: got %v, want ErrBurned", err)
			}
			if read, err := io.ReadAll(r); !errors.Is(err, ErrBurned) || len(read) > 0 {
				t.Errorf("reader: read %d bytes, %v; want ErrBurned", len(read), err)
			}
			if !allZero(r.(*storageReader).secrets.plaintext[:storageChunkSize]) {
				t.Error("the reader kept the open chunk's plaintext after Burn")
			}
			if _, err := ra.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBurned) {
				t.Errorf("ReaderAt: got %v, want ErrBurned", err)
			}
		})
	}
}

// TestStorageCipher_BurnWriters checks that after Burn the writers made
// before fail with ErrBurned at their next call, whatever they returned
// before: the writer that holds data, which it clears, at Close as at Write;
// the one that failed; and the closed one, but for Close, which cannot fail.
func TestStorageCipher_BurnWriters(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			w, err := sc.NewWriter(io.Discard, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("secret")); err != nil {
				t.Fatal(err)
			}
			closed, err := sc.NewWriter(io.Discard, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := closed.Close(); err != nil {
				t.Fatal(err)
			}
			failed, err := sc.NewWriter(&failingWriter{after: storageHeaderSize}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := failed.Write(storagePlaintext(storageChunkSize + 1)); !errors.Is(err, errFailingWriter) {
				t.Fatal(err)
			}

			sc.Burn()
			if err := w.Close(); !errors.Is(err, ErrBurned) {
				t.Errorf("writer's Close: got %v, want ErrBurned", err)
			}
			if sw := w.(*storageWriter); !allZero(sw.secrets.chunk[:cap(sw.secrets.chunk)]) {
				t.Error("the writer kept the data written to it after Burn")
			}
			if n, err := w.Write([]byte("m")); n != 0 || !errors.Is(err, ErrBurned) {
				t.Errorf("writer: wrote %d bytes, got %v, want ErrBurned", n, err)
			}
			if err := failed.Close(); !errors.Is(err, ErrBurned) {
				t.Errorf("failed writer's Close: got %v, want ErrBurned", err)
			}
			if err := closed.Close(); err != nil {
				t.Errorf("closed writer's Close: got %v, want nil", err)
			}
			if _, err := closed.Write([]byte("m")); !errors.Is(err, ErrBurned) {
				t.Errorf("closed writer: got %v, want ErrBurned", err)
			}
			if err := closed.Close(); err != nil {
				t.Errorf("closed writer's Close after Write: got %v, want nil", err)
			}
		})
	}
}

// burningWriter burns the storage cipher when a chunk is written to it.
type burningWriter struct {
	sc     StorageCipher
	header bool
}

func (b *burningWriter) Write(p []byte) (int, error) {
	if b.header {
		b.sc.Burn()
	}
	b.header = true
	return len(p), nil
}

// TestStorageCipher_BurnDuringWrite checks that a Write of several chunks,
// during which the cipher is burned, fails with ErrBurned at the next chunk,
// and clears the plaintext that the writer holds.
func TestStorageCipher_BurnDuringWrite(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	w, err := sc.NewWriter(&burningWriter{sc: sc}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(storagePlaintext(3 * storageChunkSize)); !errors.Is(err, ErrBurned) {
		t.Fatalf("Write: got %v, want ErrBurned", err)
	}
	if sw := w.(*storageWriter); !allZero(sw.secrets.chunk[:cap(sw.secrets.chunk)]) {
		t.Error("the writer kept plaintext after Burn")
	}
}

// TestStorageCipher_ReaderClears checks that the reader clears the plaintext
// it holds once Read returned an error, io.EOF too, so that Open, which reads
// through it, leaves no copy of the data in it.
func TestStorageCipher_ReaderClears(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeChaCha20Poly1305)
	data := storagePlaintext(storageChunkSize + 1)
	sealed, err := sc.Seal(data, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		sealed []byte
		want   error
	}{
		"to the end":         {sealed, nil},
		"to a changed chunk": {flipped(sealed, len(sealed)-1), ErrDecryptionFailed},
	} {
		r, err := sc.NewReader(bytes.NewReader(tc.sealed), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(r); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if !allZero(r.(*storageReader).secrets.plaintext[:storageChunkSize]) {
			t.Errorf("%s: the reader kept plaintext", name)
		}
	}
}

// TestStorageCipher_ReadAtClears checks that ReadAt of a stream that is not
// compressed clears the buffer that it opens chunks in, of which the caller
// gets only what it asked for, when it returns the data and when a chunk does
// not open.
func TestStorageCipher_ReadAtClears(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeChaCha20Poly1305)
	data := storagePlaintext(2*storageChunkSize + 1)
	sealed, err := sc.Seal(data, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		sealed []byte
		want   error
	}{
		"to the end": {sealed, nil},
		// NewReaderAt opens the first and the last chunk: change the one
		// between them.
		"to a changed chunk": {flipped(sealed, storageBlockSize+storageBlockSize/2), ErrDecryptionFailed},
	} {
		ra, err := sc.NewReaderAt(bytes.NewReader(tc.sealed), int64(len(tc.sealed)), nil)
		if err != nil {
			t.Fatal(err)
		}
		stream := ra.(*storageReaderAt).stream
		opened := &recordingAEAD{AEAD: stream.aead}
		stream.aead = opened
		if _, err := ra.ReadAt(make([]byte, len(data)), 0); !errors.Is(err, tc.want) {
			t.Fatalf("%s: ReadAt: %v, want %v", name, err, tc.want)
		}
		if !opened.cleared(t) {
			t.Errorf("%s: ReadAt keeps the plaintext of a chunk", name)
		}
	}
}

// TestStorageCipher_Writer checks the writer's calls around Close and errors:
// Close of a writer that no data was written to writes a stream of no data,
// which opens; Write after Close fails; a second Close returns nil; an error
// of the underlying writer, at the header, at a chunk or at the last chunk,
// which Close writes, is final, also one that wraps the error of a closed
// storage writer; and a missing writer or reader fails.
func TestStorageCipher_Writer(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	var buf bytes.Buffer
	w, err := sc.NewWriter(&buf, []byte("item-1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if data, _, err := openStorageEvery(t, sc, buf.Bytes(), []byte("item-1")); err != nil || len(data) != 0 {
		t.Fatalf("a stream of no data opened %d bytes, %v", len(data), err)
	}
	if _, err := w.Write([]byte("m")); !errors.Is(err, errStorageWriterClosed) {
		t.Fatalf("Write after Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	if _, err := sc.NewWriter(&failingWriter{}, nil, nil); !errors.Is(err, errFailingWriter) {
		t.Fatalf("NewWriter to a failing writer: %v", err)
	}
	w, err = sc.NewWriter(&failingWriter{after: storageHeaderSize}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(storagePlaintext(storageChunkSize + 1)); !errors.Is(err, errFailingWriter) {
		t.Fatalf("Write: %v", err)
	}
	if _, err := w.Write([]byte("m")); !errors.Is(err, errFailingWriter) {
		t.Fatalf("Write after the error: %v", err)
	}
	if err := w.Close(); !errors.Is(err, errFailingWriter) {
		t.Fatalf("Close after the error: %v", err)
	}

	// The last chunk, which Close writes, fails to write.
	w, err = sc.NewWriter(&failingWriter{after: storageHeaderSize}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := w.Close(); !errors.Is(err, errFailingWriter) {
			t.Fatalf("Close whose last chunk fails to write: %v", err)
		}
	}

	// The writer writes to a closed storage writer, whose error wraps
	// errStorageWriterClosed: Close fails, as the stream has no last chunk.
	inner, err := sc.NewWriter(io.Discard, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := sc.NewWriter(inner, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := inner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := outer.Write(storagePlaintext(storageChunkSize + 1)); !errors.Is(err, errStorageWriterClosed) {
		t.Fatalf("Write to a closed storage writer: %v", err)
	}
	for range 2 {
		if err := outer.Close(); !errors.Is(err, errStorageWriterClosed) {
			t.Fatalf("Close of a writer whose chunk failed to write: %v", err)
		}
	}

	if _, err := sc.NewWriter(nil, nil, nil); err == nil {
		t.Error("NewWriter without a writer succeeded")
	}
	if _, err := sc.NewReader(nil, nil); err == nil {
		t.Error("NewReader without a reader succeeded")
	}
	if _, err := sc.NewReaderAt(nil, 100, nil); err == nil {
		t.Error("NewReaderAt without a reader succeeded")
	}
}

// errFailingSource is the error of the failing sources of
// TestStorageCipher_SourceErrors.
var errFailingSource = errors.New("failing source")

// failingSourceAt is an io.ReaderAt that fails with errFailingSource at and
// past failAt.
type failingSourceAt struct {
	r      *bytes.Reader
	failAt int64
}

func (f failingSourceAt) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > f.failAt {
		return 0, errFailingSource
	}
	return f.r.ReadAt(p, off)
}

// TestStorageCipher_SourceErrors checks that the readers return the errors of
// their sources, at the header, the first chunk and a later one, rather than
// take them for the end of the stream.
func TestStorageCipher_SourceErrors(t *testing.T) {
	t.Parallel()

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	sealed, err := sc.Seal(storagePlaintext(storageChunkSize+1), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	failingAfter := func(n int) io.Reader {
		return io.MultiReader(bytes.NewReader(sealed[:n]), iotest.ErrReader(errFailingSource))
	}
	for _, n := range []int{0, storageHeaderSize} {
		if _, err := sc.NewReader(failingAfter(n), nil); !errors.Is(err, errFailingSource) {
			t.Errorf("NewReader of a source that fails after %d bytes: %v", n, err)
		}
		if _, err := sc.NewReaderAt(failingSourceAt{bytes.NewReader(sealed), int64(n)}, int64(len(sealed)), nil); !errors.Is(err, errFailingSource) {
			t.Errorf("NewReaderAt of a source that fails at %d: %v", n, err)
		}
	}
	r, err := sc.NewReader(failingAfter(storageBlockSize+1), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(r); !errors.Is(err, errFailingSource) {
		t.Errorf("reader of a source that fails at the second chunk: %v", err)
	}
	ra, err := sc.NewReaderAt(failingSourceAt{bytes.NewReader(sealed), storageBlockSize}, int64(len(sealed)), nil)
	if !errors.Is(err, errFailingSource) || ra != nil {
		t.Errorf("NewReaderAt of a source that fails at the last chunk: %v", err)
	}
}

// TestStorageCipher_RandomNonces checks that AES-256-GCM storage that seals
// with Go's GCM with random nonces, as in Go's FIPS 140 mode, makes streams
// that every opener opens, also at a cipher that seals with counter nonces,
// and that its nonces are random: a chunk's nonce does not end in its index.
func TestStorageCipher_RandomNonces(t *testing.T) {
	t.Parallel()

	km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
	random, err := CipherTypeAES256GCM.newStorage(km, "test storage", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	counter, err := CipherTypeAES256GCM.newStorage(km, "test storage", 0, true)
	if err != nil {
		t.Fatal(err)
	}
	data := storagePlaintext(storageChunkSize + 1)
	sealed, err := random.Seal(data, []byte("item-1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range []StorageCipher{random, counter} {
		if opened, _, err := openStorageEvery(t, sc, sealed, []byte("item-1")); err != nil || !bytes.Equal(opened, data) {
			t.Fatalf("opened %d bytes, %v", len(opened), err)
		}
	}
	// A counter nonce ends in the chunk's index, 1; a random one does so
	// once in 2³² streams.
	if bytes.HasSuffix(sealed[:storageBlockSize+cipherNonceSize], []byte{0, 0, 0, 1}) {
		t.Error("sealed the second chunk with a counter nonce")
	}
}

// TestStorageCipher_NoObjectWithError checks that NewStorageCipher and a
// storage cipher's NewWriter return a nil interface together with an error,
// and not one that holds a nil pointer: a program that tests the result for
// nil, rather than the error, would go on to use it.
func TestStorageCipher_NoObjectWithError(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		burned := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
		burned.Burn()
		for name, km := range map[string]KeyMaker{"no key maker": nil, "burned key maker": burned} {
			if sc, err := NewStorageCipher(ct, km, "ctx", 0); err == nil || sc != nil {
				t.Errorf("%s, %s: got %v, %v; want no cipher and an error", ct, name, sc, err)
			}
		}

		sc := newStorageCipher(t, ct)
		for infoName, info := range map[string]*StorageInfo{
			"no metadata": nil,
			"metadata":    {Name: "a"},
			"compression": {Compression: CompressionTypeDeflate},
		} {
			for writerName, w := range map[string]io.Writer{"no writer": nil, "failing writer": &failingWriter{}} {
				if sw, err := sc.NewWriter(w, nil, info); err == nil || sw != nil {
					t.Errorf("%s, %s, %s: got %v, %v; want no writer and an error", ct, infoName, writerName, sw, err)
				}
			}
		}
	}

	if sc, err := NewStorageCipher("unknown", newTestKeyMaker(t, KeyMakerTypeHKDFSHA512), "ctx", 0); err == nil || sc != nil {
		t.Errorf("unknown cipher type: got %v, %v; want no cipher and an error", sc, err)
	}
}

// errFailingWriter is the error of a failingWriter.
var errFailingWriter = errors.New("failing writer")

// failingWriter accepts the first after bytes, then fails.
type failingWriter struct{ after int }

func (f *failingWriter) Write(p []byte) (int, error) {
	if len(p) > f.after {
		n := f.after
		f.after = 0
		return n, errFailingWriter
	}
	f.after -= len(p)
	return len(p), nil
}

// TestStorageCipher_KeyPeriods checks that a stream changes keys at every key
// period, so that no key seals more than a period's chunks: a stream sealed
// with periods of two chunks opens with Open, a reader and a ReaderAt under
// periods of that size, also with ReadAt called concurrently in different
// periods, and fails to open under periods of another size, which key its
// chunks differently.
func TestStorageCipher_KeyPeriods(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		for _, gcmCounter := range []bool{true, false} {
			if !gcmCounter && !ct.nonceInMessage() {
				continue
			}
			t.Run(fmt.Sprintf("%s/counter=%t", ct, gcmCounter), func(t *testing.T) {
				t.Parallel()

				km := newTestKeyMaker(t, KeyMakerTypeBLAKE3)
				cipherWith := func(periodBits uint) *storageCipher {
					t.Helper()

					sc, err := ct.newStorage(km, "periods", 0, gcmCounter)
					if err != nil {
						t.Fatal(err)
					}
					sc.periodBits = periodBits
					return sc
				}
				// Five chunks, in periods 0, 0, 1, 1 and 2.
				data, ad := storagePlaintext(4*storageChunkSize+10), []byte("item-1")
				sealed, err := cipherWith(1).Seal(data, ad, nil)
				if err != nil {
					t.Fatal(err)
				}
				if chunks, _, _ := storageLayout(int64(len(sealed))); chunks != 5 {
					t.Fatalf("sealed %d chunks, want 5", chunks)
				}
				opened, _, err := openStorageEvery(t, cipherWith(1), sealed, ad)
				if err != nil || !bytes.Equal(opened, data) {
					t.Fatalf("opened %d bytes, %v", len(opened), err)
				}
				for _, periodBits := range []uint{0, 2, storagePeriodBits} {
					if _, _, err := openStorageEvery(t, cipherWith(periodBits), sealed, ad); !errors.Is(err, errStorageChunk) {
						t.Errorf("opened under periods of 2^%d chunks: %v, want errStorageChunk", periodBits, err)
					}
				}

				ra, err := cipherWith(1).NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), ad)
				if err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				for i := range 20 {
					off := int64(i%4)*storageChunkSize + 5
					wg.Go(func() {
						got := make([]byte, 10)
						if _, err := ra.ReadAt(got, off); err != nil || !bytes.Equal(got, data[off:off+10]) {
							t.Errorf("ReadAt(%d): %x, %v", off, got, err)
						}
					})
				}
				wg.Wait()
			})
		}
	}
}

// TestStorageCipher_BurnPeriods checks that Burn ends a stream's keys: a
// stream fails with ErrBurned to seal or open a chunk of a key period that it
// has yet to key, so that no key is derived after Burn.
func TestStorageCipher_BurnPeriods(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		sc := newStorageCipher(t, ct).(*storageCipher)
		header := make([]byte, storageHeaderSize)
		header[0] = storageVersion
		sealer, err := sc.newStream(header, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		opener, err := sc.newStream(header, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		sc.Burn()
		if _, err := sealer.seal(nil, []byte("chunk"), 1<<storagePeriodBits, true); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: seal in the next period after Burn: %v, want ErrBurned", ct, err)
		}
		if _, err := opener.open(nil, make([]byte, storageChunkOverhead+1), 1<<storagePeriodBits, true); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: open in the next period after Burn: %v, want ErrBurned", ct, err)
		}
	}
}

// TestStorageCipher_Concurrent checks, under the race detector, that Seal,
// Open, NewWriter, ReadAt of one ReaderAt and Burn on one storage cipher never
// race.
func TestStorageCipher_Concurrent(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			data := storagePlaintext(storageChunkSize + 10)
			sealed, err := sc.Seal(data, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
			if err != nil {
				t.Fatal(err)
			}
			ok := func(err error) {
				if err != nil && !errors.Is(err, ErrBurned) {
					t.Error(err)
				}
			}
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					_, err := sc.Seal(data, nil, nil)
					ok(err)
				})
				wg.Go(func() {
					_, _, err := sc.Open(sealed, nil)
					ok(err)
				})
				wg.Go(func() {
					w, err := sc.NewWriter(io.Discard, nil, nil)
					if err == nil {
						_, err = w.Write(data)
						ok(err)
						err = w.Close()
					}
					ok(err)
				})
				wg.Go(func() {
					_, err := ra.ReadAt(make([]byte, 20), ra.Size()-15)
					if !errors.Is(err, io.EOF) {
						ok(err)
					}
				})
				if i == 10 {
					wg.Go(sc.Burn)
				}
			}
			wg.Wait()
		})
	}
}

// recordingKeyMaker records the parties of the keys derived through it.
type recordingKeyMaker struct {
	KeyMaker

	parties map[string]int
}

func (rkm recordingKeyMaker) DeriveKey(keyContext, keyParty string, keyLength int) ([]byte, error) {
	rkm.parties[keyParty]++
	return rkm.KeyMaker.DeriveKey(keyContext, keyParty, keyLength)
}

// takeSessionChains takes the chains from the embedded key maker, which must
// be crop's, so that session ciphers accept the wrapper.
func (rkm recordingKeyMaker) takeSessionChains(chains ...sessionChain) error {
	return rkm.KeyMaker.(sessionRegistry).takeSessionChains(chains...)
}

func (recordingKeyMaker) isTestKeyMaker() {}

// TestCipher_TypeBinding checks that the cipher type and the use are bound
// into every key: the sessions and storage of every cipher type over the same
// key maker, key context and parties derive their keys for distinct parties,
// so that no two of them are keyed with the same bytes.
func TestCipher_TypeBinding(t *testing.T) {
	t.Parallel()

	km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
	rkm := recordingKeyMaker{KeyMaker: km, parties: make(map[string]int)}
	for _, ct := range allCipherTypes {
		// Parties that resemble the storage label, too.
		for _, parties := range [][2]string{{"a", "b"}, {"storage", ""}} {
			if _, err := NewSessionCipher(ct, rkm, "ctx", parties[0], parties[1], false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := NewStorageCipher(ct, rkm, "ctx", 0); err != nil {
			t.Fatal(err)
		}
	}
	if want := 5 * len(allCipherTypes); len(rkm.parties) != want {
		t.Errorf("keys derived for %d distinct parties, want %d: %v", len(rkm.parties), want, rkm.parties)
	}
}

// TestCipher_PublishedVectors checks the AEADs that the cipher types use
// against published vectors: ChaCha20-Poly1305 against RFC 8439, section
// 2.8.2, and AES-256-GCM against test case 16 of McGrew and Viega's GCM
// specification, with both GCMs that sessions use: the one that takes crop's
// counter nonces, as outside Go's FIPS 140 mode, seals the vector, and Go's
// GCM with random nonces, as in it, which draws its own nonce, opens nonce ‖
// ciphertext ‖ tag.
func TestCipher_PublishedVectors(t *testing.T) {
	t.Parallel()

	t.Run("ChaCha20-Poly1305 RFC 8439 2.8.2", func(t *testing.T) {
		t.Parallel()

		key := mustHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
		nonce := mustHex(t, "070000004041424344454647")
		ad := mustHex(t, "50515253c0c1c2c3c4c5c6c7")
		plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
		want := mustHex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"+
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"+
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"+
			"3ff4def08e4b7a9de576d26586cec64b6116"+ // Ciphertext.
			"1ae10b594f09e26a7e902ecbd0600691") // Tag.

		aead, err := CipherTypeChaCha20Poly1305.newAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := aead.Seal(nil, nonce, plaintext, ad); !bytes.Equal(got, want) {
			t.Fatalf("sealed %x, want %x", got, want)
		}
	})

	t.Run("AES-256-GCM McGrew-Viega test case 16", func(t *testing.T) {
		t.Parallel()

		key := mustHex(t, "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
		nonce := mustHex(t, "cafebabefacedbaddecaf888")
		ad := mustHex(t, "feedfacedeadbeeffeedfacedeadbeefabaddad2")
		plaintext := mustHex(t, "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"+
			"1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
		ciphertext := mustHex(t, "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"+
			"8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662")
		tag := mustHex(t, "76fc6ece0f4e1768cddf8853bb2d551b")

		counter, err := newCounterGCM(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := counter.Seal(nil, nonce, plaintext, ad); !bytes.Equal(got, slices.Concat(ciphertext, tag)) {
			t.Fatalf("sealed %x, want %x", got, slices.Concat(ciphertext, tag))
		}
		aead, err := CipherTypeAES256GCM.newAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		sealed := slices.Concat(nonce, ciphertext, tag)
		if got, err := aead.Open(nil, nil, sealed, ad); err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("opened %x, %v", got, err)
		}
		if _, err := aead.Open(nil, nil, flipped(sealed, len(sealed)-1), ad); err == nil {
			t.Fatal("opened a changed tag")
		}
	})
}

// TestCipher_FIPS140OnlyMode checks Go's FIPS 140-only mode: making a cipher
// of ChaCha20-Poly1305, which FIPS 140 does not approve, fails with an error,
// and AES-256-GCM storage works, so that SolidV1 runs there; its sessions,
// TestSessionCipher_FIPS140Interop checks. GODEBUG=fips140=only takes effect
// only at startup, so the test runs itself again in that mode.
func TestCipher_FIPS140OnlyMode(t *testing.T) {
	t.Parallel()

	const childEnv = "CROP_TEST_FIPS140_ONLY_CHILD"
	if !fips140.Enforced() {
		if os.Getenv(childEnv) != "" {
			t.Fatal("the test process does not run in FIPS 140-only mode")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v") //nolint:gosec // Runs this test binary again.
		// The race detector would wait a second before the child exits.
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", childEnv+"=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
		out, err := cmd.CombinedOutput()
		// Require the PASS line, so that a child that runs no test fails.
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("in FIPS 140-only mode: %v\n%s", err, out)
		}
		return
	}

	km := newTestKeyMaker(t, KeyMakerTypeHKDFSHA512)
	if _, err := NewSessionCipher(CipherTypeChaCha20Poly1305, km, "ctx", "a", "b", false); !errors.Is(err, errChaCha20Poly1305FIPS140Only) {
		t.Errorf("ChaCha20-Poly1305 session: got %v, want errChaCha20Poly1305FIPS140Only", err)
	}
	if _, err := NewStorageCipher(CipherTypeChaCha20Poly1305, km, "ctx", 0); !errors.Is(err, errChaCha20Poly1305FIPS140Only) {
		t.Errorf("ChaCha20-Poly1305 storage: got %v, want errChaCha20Poly1305FIPS140Only", err)
	}

	// AES-256-GCM storage seals with random nonces, opens them, and opens
	// the counter nonces of streams sealed outside FIPS 140 mode.
	sc := newStorageCipher(t, CipherTypeAES256GCM)
	sealed, err := sc.Seal([]byte("m"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := openStorageEvery(t, sc, sealed, nil); err != nil {
		t.Fatal(err)
	}
	// A counter nonce ends in the chunk's index, 0; a random one does so
	// once in 2³² streams.
	if bytes.HasSuffix(sealed[:storageHeaderSize+cipherNonceSize], make([]byte, 4)) {
		t.Error("sealed with a counter nonce in FIPS 140-only mode")
	}
	openStorageVectors(t, KeyMakerTypeHKDFSHA512, CipherTypeAES256GCM)
}

// TestSessionCipher_FIPS140Interop checks that the AES-256-GCM sessions that
// NewSessionCipher makes interoperate across Go's FIPS 140 modes off, on and
// only: it runs itself again in each mode, as GODEBUG=fips140 takes effect
// only at startup, so that it checks all three whether the test process runs
// outside FIPS 140 mode or under GODEBUG=fips140=on. In each mode, a receiver
// opens the vectors of both kinds of nonces, as peers seal them outside FIPS
// 140 mode and in it, and a sender seals the vectors' messages, which the test
// process opens at receivers of both kinds. Outside FIPS 140 mode, the sender
// must seal the counter-nonce vectors exactly, and in FIPS 140 mode, which
// refuses or does not approve counter nonces from crop, with random nonces.
func TestSessionCipher_FIPS140Interop(t *testing.T) {
	t.Parallel()

	const modeEnv, outEnv = "CROP_TEST_FIPS140_INTEROP_MODE", "CROP_TEST_FIPS140_INTEROP_OUT"
	if mode := os.Getenv(modeEnv); mode != "" {
		fips140InteropChild(t, mode, os.Getenv(outEnv))
		return
	}

	name := t.Name()
	for _, mode := range []string{"off", "on", "only"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			out := filepath.Join(t.TempDir(), "sealed.json")
			cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.v") //nolint:gosec // Runs this test binary again.
			// The race detector would wait a second before the child exits.
			cmd.Env = append(os.Environ(), "GODEBUG=fips140="+mode, modeEnv+"="+mode, outEnv+"="+out, "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
			output, err := cmd.CombinedOutput()
			// Require the PASS line, so that a child that runs no test fails.
			if err != nil || !strings.Contains(string(output), "--- PASS: "+name) {
				t.Fatalf("in FIPS 140 mode %s: %v\n%s", mode, err, output)
			}
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			var sealed []fips140InteropMessage
			if err := json.Unmarshal(data, &sealed); err != nil {
				t.Fatal(err)
			}
			if len(sealed) != 2*len(allKeyMakers) {
				t.Fatalf("the child sealed %d messages, want %d", len(sealed), 2*len(allKeyMakers))
			}

			for _, m := range sealed {
				counter := newVectorSessionCipher(t, m.KeyMakerType, CipherTypeAES256GCM, "alice", "bob", true)
				setNextSealSeq(t, counter, m.Seq)
				want, _, err := counter.Seal(nil, []byte("crop session vector"), []byte("header"))
				if err != nil {
					t.Fatal(err)
				}
				if isCounter := m.Sealed == hex.EncodeToString(want); isCounter != (mode == "off") {
					t.Errorf("%s: message %d sealed with counter nonces: %t, want %t", m.KeyMakerType, m.Seq, isCounter, mode == "off")
				}
				for _, gcmCounter := range []bool{true, false} {
					bob := newVectorSessionCipher(t, m.KeyMakerType, CipherTypeAES256GCM, "bob", "alice", gcmCounter)
					openSessionCipherVector(t, bob, m.Sealed, m.Seq)
				}
			}
		})
	}
}

// fips140InteropMessage is a message that TestSessionCipher_FIPS140Interop's
// sender sealed in a child process: the vectors' message under the vectors'
// keys of the key maker type, with the sequence number, in hex.
type fips140InteropMessage struct {
	KeyMakerType KeyMakerType
	Seq          uint64
	Sealed       string
}

// fips140InteropChild is TestSessionCipher_FIPS140Interop in the child
// process that runs in the FIPS 140 mode: receivers that NewSessionCipher
// makes open every AES-256-GCM vector, and senders that it makes seal the
// vectors' message per key maker type, as the first message and the first one
// of key period 1, which it writes to the file out as JSON.
func fips140InteropChild(t *testing.T, mode, out string) {
	t.Helper()

	if fips140.Enabled() != (mode != "off") || fips140.Enforced() != (mode == "only") {
		t.Fatalf("the test process does not run in FIPS 140 mode %s", mode)
	}
	for _, v := range sessionCipherVectors {
		if v.ct == CipherTypeAES256GCM {
			bob, err := NewSessionCipher(v.ct, newVectorKeyMaker(t, v.kmt), "vector", "bob", "alice", false)
			if err != nil {
				t.Fatal(err)
			}
			openSessionCipherVector(t, bob, v.first, 1)
			openSessionCipherVector(t, bob, v.nextFirst, bob.(*sessionCipher).periodStart(1))
		}
	}

	sealed := make([]fips140InteropMessage, 0, 2*len(allKeyMakers))
	for _, kmc := range allKeyMakers {
		alice, err := NewSessionCipher(CipherTypeAES256GCM, newVectorKeyMaker(t, kmc.kmt), "vector", "alice", "bob", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, seq := range []uint64{1, alice.(*sessionCipher).periodStart(1)} {
			setNextSealSeq(t, alice, seq)
			s, _, err := alice.Seal(nil, []byte("crop session vector"), []byte("header"))
			if err != nil {
				t.Fatal(err)
			}
			sealed = append(sealed, fips140InteropMessage{KeyMakerType: kmc.kmt, Seq: seq, Sealed: hex.EncodeToString(s)})
		}
	}
	data, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil { //nolint:gosec // The parent names a file in its temporary directory.
		t.Fatal(err)
	}
}

// BenchmarkSessionCipher measures sealing and opening a 1 400-byte message in
// place, as a network protocol does, with a 48-byte header as additional data,
// and reports the allocations, which the cipher's scratch buffers avoid.
// AES-256-GCM runs with counter nonces at both ends, as outside Go's FIPS 140
// mode, and with random nonces at both ends, as in it; run the benchmark under
// GODEBUG=fips140=on to measure FIPS 140 mode's GCM.
func BenchmarkSessionCipher(b *testing.B) {
	for _, ct := range allCipherTypes {
		for _, gcmCounter := range []bool{true, false} {
			name := ct.String()
			switch {
			case !ct.nonceInMessage() && !gcmCounter:
				continue // Its nonces are counter nonces only.
			case ct.nonceInMessage():
				name += fmt.Sprintf("/gcmCounter=%t", gcmCounter)
			}
			b.Run(name, func(b *testing.B) {
				sealer, errS := ct.newSession(newTestKeyMaker(b, KeyMakerTypeHKDFSHA512), "benchmark", "a", "b", false, gcmCounter)
				opener, errO := ct.newSession(newTestKeyMaker(b, KeyMakerTypeHKDFSHA512), "benchmark", "b", "a", false, gcmCounter)
				if err := errors.Join(errS, errO); err != nil {
					b.Fatal(err)
				}
				const size = 1400
				ad := make([]byte, 48)
				buf := make([]byte, size+sealer.Overhead())
				b.ReportAllocs()
				b.SetBytes(size)
				for b.Loop() {
					sealed, _, err := sealer.Seal(buf[:0], buf[SessionSeqSize:SessionSeqSize+size], ad)
					if err != nil {
						b.Fatal(err)
					}
					if _, _, err := opener.Open(sealed[SessionSeqSize:SessionSeqSize], sealed, ad); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
