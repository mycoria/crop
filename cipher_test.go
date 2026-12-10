package crop

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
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
			sealChain, openChain := sa.sealChain, sb.openChain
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
		if _, err := NewStorageCipher(ct, nil, "ctx"); !errors.Is(err, errMissingKeyMaker) {
			t.Errorf("%s storage without key maker: got %v, want errMissingKeyMaker", ct, err)
		}
	}
}

// TestCipher_DerivationFailures checks that the ciphers fail closed when a key
// cannot be derived. No session starts from a key maker that fails, or that
// derives an all-zero chain key, which a cleared buffer holds; no storage
// cipher from a burned key maker. A session whose next key period's key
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
			km.Burn()
			if _, err := NewStorageCipher(ct, km, "ctx"); !errors.Is(err, ErrBurned) {
				t.Errorf("storage from a burned key maker: got %v, want ErrBurned", err)
			}

			a, _ := newSessionPair(t, ct, false)
			c, d := newSessionPair(t, ct, false)
			clear(a.(*sessionCipher).sealChain)
			clear(d.(*sessionCipher).openChain)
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
			if sb.openPrev == nil || sb.openNext == nil || sb.openChain == nil {
				t.Fatal("the receiver holds no previous or next key")
			}
			chains := [][]byte{sa.sealChain, sa.openChain, sb.openChain}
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
			if !allZero(sa.sealNonce[:]) || !allZero(sb.openNonce[:]) {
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

// TestStorageCipher_RoundTrip checks that sealed data opens with the same
// additional data, also empty data, that Seal adds Overhead bytes, and that
// sealing the same data twice gives different messages, as the nonces are
// random.
func TestStorageCipher_RoundTrip(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			if sc.Overhead() != 28 || sc.Type() != ct {
				t.Fatalf("Overhead() = %d, Type() = %s", sc.Overhead(), sc.Type())
			}
			for _, data := range [][]byte{[]byte("secret key"), {}} {
				sealed, err := sc.Seal(data, []byte("key-1"))
				if err != nil {
					t.Fatal(err)
				}
				if len(sealed) != len(data)+sc.Overhead() {
					t.Fatalf("sealed %d bytes into %d", len(data), len(sealed))
				}
				again, err := sc.Seal(data, []byte("key-1"))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(sealed, again) {
					t.Fatal("sealing twice gave the same message")
				}
				opened, err := sc.Open(sealed, []byte("key-1"))
				if err != nil || !bytes.Equal(opened, data) {
					t.Fatalf("opened %q, %v", opened, err)
				}
			}
		})
	}
}

// TestStorageCipher_Tamper checks that Open rejects every changed message
// with ErrDecryptionFailed: other additional data, so that sealed items
// cannot be swapped, a changed nonce, ciphertext or tag, and a truncated
// message.
func TestStorageCipher_Tamper(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			sealed, err := sc.Seal([]byte("secret key"), []byte("key-1"))
			if err != nil {
				t.Fatal(err)
			}
			for name, tc := range map[string]struct {
				sealed, ad []byte
			}{
				"other additional data": {sealed, []byte("key-2")},
				"nonce":                 {flipped(sealed, 0), []byte("key-1")},
				"ciphertext":            {flipped(sealed, cipherNonceSize), []byte("key-1")},
				"tag":                   {flipped(sealed, len(sealed)-1), []byte("key-1")},
				"truncated":             {sealed[:len(sealed)-1], []byte("key-1")},
				"shorter than overhead": {sealed[:sc.Overhead()-1], []byte("key-1")},
			} {
				if _, err := sc.Open(tc.sealed, tc.ad); !errors.Is(err, ErrDecryptionFailed) {
					t.Errorf("%s: got %v, want ErrDecryptionFailed", name, err)
				}
			}
		})
	}
}

// oversizedStorageMessage returns a buffer one byte longer than the longest
// message a StorageCipher opens. It is made once and kept, so that it costs
// address space only: Go zeroes a freed span before it reuses it, which would
// touch the whole GiB.
var oversizedStorageMessage = sync.OnceValue(func() []byte {
	return make([]byte, cipherNonceSize+storageMaxMessageSize+cipherTagSize+1)
})

// TestStorageCipher_Limits checks the per-key limits: Seal fails with
// ErrLimitReached after 2³² messages or 2⁵² bytes, as random nonces then
// collide too likely, refuses a plaintext over 1 GiB, on which the AEADs would
// panic, and Open rejects a message over that bound before any work.
func TestStorageCipher_Limits(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			impl := sc.(*storageCipher)
			impl.sealed = storageMaxSeals - 1
			if _, err := sc.Seal([]byte("m"), nil); err != nil {
				t.Fatal(err)
			}
			if _, err := sc.Seal([]byte("m"), nil); !errors.Is(err, ErrLimitReached) {
				t.Fatalf("after 2³² messages: got %v, want ErrLimitReached", err)
			}

			impl.sealed, impl.sealedBytes = 0, storageMaxBytes-5
			if _, err := sc.Seal([]byte("12345"), nil); err != nil {
				t.Fatal(err)
			}
			if _, err := sc.Seal([]byte("6"), nil); !errors.Is(err, ErrLimitReached) {
				t.Fatalf("after 2⁵² bytes: got %v, want ErrLimitReached", err)
			}

			impl.sealedBytes = 0
			big := oversizedStorageMessage()
			if _, err := sc.Seal(big[:storageMaxMessageSize+1], nil); !errors.Is(err, errMessageTooLarge) {
				t.Fatalf("over 1 GiB: got %v, want errMessageTooLarge", err)
			}
			// The bound's own error, not the AEAD's, which would reject the
			// message too.
			if _, err := sc.Open(big, nil); !errors.Is(err, errOpenTooLong) {
				t.Fatalf("open over 1 GiB: got %v, want errOpenTooLong", err)
			}
		})
	}
}

// TestStorageCipher_Burn checks that after Burn, Seal and Open fail with
// ErrBurned before any other check.
func TestStorageCipher_Burn(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			sc.Burn()
			sc.Burn()
			if _, err := sc.Seal([]byte("m"), nil); !errors.Is(err, ErrBurned) {
				t.Fatalf("Seal: got %v, want ErrBurned", err)
			}
			if _, err := sc.Open(nil, nil); !errors.Is(err, ErrBurned) {
				t.Fatalf("Open: got %v, want ErrBurned", err)
			}
		})
	}
}

// TestStorageCipher_Concurrent checks, under the race detector, that Seal,
// Open and Burn on one storage cipher never race.
func TestStorageCipher_Concurrent(t *testing.T) {
	t.Parallel()

	for _, ct := range allCipherTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			sc := newStorageCipher(t, ct)
			sealed, err := sc.Seal([]byte("m"), nil)
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := range 50 {
				wg.Go(func() {
					if _, err := sc.Seal([]byte("m"), nil); err != nil && !errors.Is(err, ErrBurned) {
						t.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := sc.Open(sealed, nil); err != nil && !errors.Is(err, ErrBurned) {
						t.Error(err)
					}
				})
				if i == 25 {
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
		if _, err := NewStorageCipher(ct, rkm, "ctx"); err != nil {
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
	if _, err := NewStorageCipher(CipherTypeChaCha20Poly1305, km, "ctx"); !errors.Is(err, errChaCha20Poly1305FIPS140Only) {
		t.Errorf("ChaCha20-Poly1305 storage: got %v, want errChaCha20Poly1305FIPS140Only", err)
	}

	sc := newStorageCipher(t, CipherTypeAES256GCM)
	sealed, err := sc.Seal([]byte("m"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Open(sealed, nil); err != nil {
		t.Fatal(err)
	}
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
