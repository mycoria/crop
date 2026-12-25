package crop

// Note: LLM-Generated.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// newX25519 creates a key exchange and returns it with its exchange message.
func newX25519(t *testing.T) (KeyExchange, []byte) {
	t.Helper()

	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange error: %v", err)
	}
	msg, err := ke.ExchangeMsg()
	if err != nil {
		t.Fatalf("ExchangeMsg error: %v", err)
	}
	return ke, msg
}

func TestKeyExchangeType_IsValid(t *testing.T) {
	t.Parallel()

	if !KeyExchangeTypeX25519.IsValid() {
		t.Fatalf("expected X25519 to be valid")
	}
	if (KeyExchangeType("NOPE")).IsValid() {
		t.Fatalf("expected unknown type to be invalid")
	}
}

func TestNewKeyExchange_InvalidType(t *testing.T) {
	t.Parallel()

	ke, err := NewKeyExchange(KeyExchangeType("invalid"))
	if err == nil {
		t.Fatalf("expected error for invalid key exchange type")
	}
	if ke != nil {
		t.Fatalf("expected nil KeyExchange for invalid type")
	}
}

func TestNewKeyExchange_X25519_CreatesUsable(t *testing.T) {
	t.Parallel()

	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange(X25519) error: %v", err)
	}
	if ke == nil {
		t.Fatalf("NewKeyExchange(X25519) returned nil")
	}
	if ke.Type() != KeyExchangeTypeX25519 {
		t.Fatalf("Type() = %q, want %q", ke.Type(), KeyExchangeTypeX25519)
	}

	exMsg, err := ke.ExchangeMsg()
	if err != nil {
		t.Fatalf("ExchangeMsg() error: %v", err)
	}
	// X25519 public key bytes must be 32 bytes and parseable
	if len(exMsg) != 32 {
		t.Fatalf("ExchangeMsg length = %d, want 32", len(exMsg))
	}
	if _, err := ecdh.X25519().NewPublicKey(exMsg); err != nil {
		t.Fatalf("ExchangeMsg() did not produce a valid X25519 public key: %v", err)
	}
}

func TestX25519_ECDHSharedSecret_MatchBetweenPeers(t *testing.T) {
	t.Parallel()

	// Create two peers
	aliceKE, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("alice NewKeyExchange error: %v", err)
	}
	bobKE, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("bob NewKeyExchange error: %v", err)
	}

	// Assert concrete types to access private keys (package-internal)
	alice := aliceKE.(*X25519KeyExchange)
	bob := bobKE.(*X25519KeyExchange)

	// Exchange public messages
	aliceMsg, err := alice.ExchangeMsg()
	if err != nil {
		t.Fatalf("alice.ExchangeMsg error: %v", err)
	}
	bobMsg, err := bob.ExchangeMsg()
	if err != nil {
		t.Fatalf("bob.ExchangeMsg error: %v", err)
	}

	// Parse each other's public keys and compute the ECDH secrets directly.
	aliceRemote, err := ecdh.X25519().NewPublicKey(bobMsg)
	if err != nil {
		t.Fatalf("alice parse bob pubkey: %v", err)
	}
	bobRemote, err := ecdh.X25519().NewPublicKey(aliceMsg)
	if err != nil {
		t.Fatalf("bob parse alice pubkey: %v", err)
	}

	aliceSecret, err := alice.privKey.ECDH(aliceRemote)
	if err != nil {
		t.Fatalf("alice ECDH: %v", err)
	}
	bobSecret, err := bob.privKey.ECDH(bobRemote)
	if err != nil {
		t.Fatalf("bob ECDH: %v", err)
	}

	if !bytes.Equal(aliceSecret, bobSecret) {
		t.Fatalf("ECDH secrets differ\nalice: %x\n  bob: %x", aliceSecret, bobSecret)
	}
}

// TestX25519_MakeKeys_RejectsInvalidMessages checks that MakeKeys fails with
// ErrInvalidFormat on a message of the wrong length and on every low-order
// point, which would make the shared secret all zeros, and leaves the key
// exchange unused.
func TestX25519_MakeKeys_RejectsInvalidMessages(t *testing.T) {
	t.Parallel()

	msgs := map[string][]byte{
		"empty":     nil,
		"too short": make([]byte, 31),
		"too long":  make([]byte, 33),
	}
	for name, point := range x25519LowOrderPoints(t) {
		msgs["low-order point "+name] = point
	}
	for name, msg := range msgs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ke, _ := newX25519(t)
			if _, err := ke.MakeKeys(msg, KeyMakerTypeBLAKE3); !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("MakeKeys = %v, want ErrInvalidFormat", err)
			}
			_, peerMsg := newX25519(t)
			if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3); err != nil {
				t.Fatalf("MakeKeys after a failed call: %v", err)
			}
		})
	}
}

func TestX25519_MakeKeys_ErrCannotReuse(t *testing.T) {
	t.Parallel()

	// Create an instance and force it into a "used" state.
	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange error: %v", err)
	}
	x := ke.(*X25519KeyExchange)
	x.used = true

	var dummyKMT KeyMakerType
	_, err = x.MakeKeys(make([]byte, 32), dummyKMT) // exchMsg won't be used due to early check
	if err == nil {
		t.Fatalf("expected ErrCannotReuse on second MakeKeys call")
	}
	if !errors.Is(err, ErrCannotReuse) {
		t.Fatalf("expected ErrCannotReuse, got %v", err)
	}
}

func TestX25519_TypeAndBurn_NoPanic(t *testing.T) {
	t.Parallel()

	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange error: %v", err)
	}

	if ke.Type() != KeyExchangeTypeX25519 {
		t.Fatalf("Type() = %q, want %q", ke.Type(), KeyExchangeTypeX25519)
	}

	// Burn drops the private key, so the key exchange cannot be used anymore.
	ke.Burn()
	if _, err := ke.ExchangeMsg(); !errors.Is(err, ErrBurned) {
		t.Fatalf("ExchangeMsg after Burn: expected ErrBurned, got %v", err)
	}
	if _, err := ke.MakeKeys(make([]byte, 32), KeyMakerTypeBLAKE3); !errors.Is(err, ErrBurned) {
		t.Fatalf("MakeKeys after Burn: expected ErrBurned, got %v", err)
	}
}

// TestX25519_BurnAfterMakeKeys checks that MakeKeys fails with ErrBurned, not
// ErrCannotReuse, once a used key exchange is burned.
func TestX25519_BurnAfterMakeKeys(t *testing.T) {
	t.Parallel()

	ke, _ := newX25519(t)
	_, peerMsg := newX25519(t)
	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3); err != nil {
		t.Fatalf("MakeKeys error: %v", err)
	}

	ke.Burn()
	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3); !errors.Is(err, ErrBurned) {
		t.Fatalf("MakeKeys after Burn: expected ErrBurned, got %v", err)
	}
}

// TestX25519_DropsPrivateKeyAfterMakeKeys checks that a successful MakeKeys
// drops the private key for forward secrecy, while ExchangeMsg keeps working.
func TestX25519_DropsPrivateKeyAfterMakeKeys(t *testing.T) {
	t.Parallel()

	ke, msg := newX25519(t)
	_, peerMsg := newX25519(t)

	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3); err != nil {
		t.Fatalf("MakeKeys error: %v", err)
	}
	if ke.(*X25519KeyExchange).privKey != nil {
		t.Fatal("private key kept after successful MakeKeys")
	}
	msgAfter, err := ke.ExchangeMsg()
	if err != nil {
		t.Fatalf("ExchangeMsg after MakeKeys: %v", err)
	}
	if !bytes.Equal(msg, msgAfter) {
		t.Fatalf("ExchangeMsg changed after MakeKeys\nbefore: %x\n after: %x", msg, msgAfter)
	}

	// Mutating a returned exchange message must not corrupt the cached public key.
	clear(msgAfter)
	msgFresh, err := ke.ExchangeMsg()
	if err != nil {
		t.Fatalf("ExchangeMsg after mutation: %v", err)
	}
	if !bytes.Equal(msg, msgFresh) {
		t.Fatalf("mutating a returned exchange message changed the cached public key\nbefore: %x\n after: %x", msg, msgFresh)
	}
}

func TestX25519_MakeKeys_BothSidesDeriveSameKeys(t *testing.T) {
	t.Parallel()

	alice, aliceMsg := newX25519(t)
	bob, bobMsg := newX25519(t)

	// A failed MakeKeys does not use up the key exchange.
	if _, err := alice.MakeKeys(bobMsg, KeyMakerType("invalid")); err == nil {
		t.Fatalf("expected error for invalid key maker type")
	}

	// Capture the private keys before MakeKeys drops them for forward secrecy.
	alicePriv := alice.(*X25519KeyExchange).privKey
	bobPriv := bob.(*X25519KeyExchange).privKey

	aliceKM, err := alice.MakeKeys(bobMsg, KeyMakerTypeBLAKE3)
	if err != nil {
		t.Fatalf("alice.MakeKeys error: %v", err)
	}
	bobKM, err := bob.MakeKeys(aliceMsg, KeyMakerTypeBLAKE3)
	if err != nil {
		t.Fatalf("bob.MakeKeys error: %v", err)
	}

	// The key material is the shared secret, followed by both public keys in
	// ascending order.
	secret, err := alicePriv.ECDH(bobPriv.PublicKey())
	if err != nil {
		t.Fatalf("ECDH error: %v", err)
	}
	lowPubKey, highPubKey := aliceMsg, bobMsg
	if bytes.Compare(lowPubKey, highPubKey) > 0 {
		lowPubKey, highPubKey = highPubKey, lowPubKey
	}
	wantMaterial := slices.Concat(secret, lowPubKey, highPubKey)
	for name, km := range map[string]KeyMaker{"alice": aliceKM, "bob": bobKM} {
		if got := *km.(*BLAKE3KeyMaker).material; !bytes.Equal(got, wantMaterial) {
			t.Fatalf("%s key material mismatch\n got: %x\nwant: %x", name, got, wantMaterial)
		}
	}

	aliceKey, err := aliceKM.DeriveKey("ctx", "party", 32)
	if err != nil {
		t.Fatalf("alice DeriveKey error: %v", err)
	}
	bobKey, err := bobKM.DeriveKey("ctx", "party", 32)
	if err != nil {
		t.Fatalf("bob DeriveKey error: %v", err)
	}
	if !bytes.Equal(aliceKey, bobKey) {
		t.Fatalf("derived keys differ\nalice: %x\n  bob: %x", aliceKey, bobKey)
	}

	// The key exchange can only be used once.
	if _, err := alice.MakeKeys(bobMsg, KeyMakerTypeBLAKE3); !errors.Is(err, ErrCannotReuse) {
		t.Fatalf("expected ErrCannotReuse, got %v", err)
	}
	// The exchange message is still available after making keys.
	if msg, err := alice.ExchangeMsg(); err != nil || !bytes.Equal(msg, aliceMsg) {
		t.Fatalf("ExchangeMsg after MakeKeys = %x, %v; want %x", msg, err, aliceMsg)
	}
}

// TestX25519_MakeKeys_ConcurrentOnlyOnce checks that concurrent MakeKeys calls
// on the same key exchange succeed only once.
func TestX25519_MakeKeys_ConcurrentOnlyOnce(t *testing.T) {
	t.Parallel()

	for range 20 {
		ke, _ := newX25519(t)
		_, peerMsg := newX25519(t)

		var successes atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				_, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3)
				switch {
				case err == nil:
					successes.Add(1)
				case !errors.Is(err, ErrCannotReuse):
					t.Errorf("MakeKeys: expected ErrCannotReuse, got %v", err)
				}
			})
		}
		wg.Wait()
		if n := successes.Load(); n != 1 {
			t.Fatalf("MakeKeys succeeded %d times, want once", n)
		}
	}
}

// TestX25519_AccessDuringBurn checks with -race that the key exchange is safe
// to use while it is burned.
func TestX25519_AccessDuringBurn(t *testing.T) {
	t.Parallel()

	_, peerMsg := newX25519(t)

	for range 10 {
		ke, _ := newX25519(t)

		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := ke.ExchangeMsg(); err != nil && !errors.Is(err, ErrBurned) {
				t.Errorf("ExchangeMsg: expected ErrBurned, got %v", err)
			}
		})
		wg.Go(func() {
			if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBLAKE3); err != nil && !errors.Is(err, ErrBurned) {
				t.Errorf("MakeKeys: expected ErrBurned, got %v", err)
			}
		})
		wg.Go(ke.Burn)
		wg.Wait()
	}
}

// runKeyExchange runs the role flow between a new initiator and responder of
// the type, and returns them with their key makers.
func runKeyExchange(t *testing.T, kxt KeyExchangeType) (initiator, responder KeyExchange, initiatorKM, responderKM KeyMaker) {
	t.Helper()

	initiator = newKeyExchange(t, kxt, false)
	responder = newKeyExchange(t, kxt, true)
	responderKM = mustMakeKeys(t, responder, mustExchangeMsg(t, initiator))
	initiatorKM = mustMakeKeys(t, initiator, mustExchangeMsg(t, responder))
	return initiator, responder, initiatorKM, responderKM
}

// TestKeyExchanges_RoleFlow checks the contract of every key exchange type:
// the role flow gives both sides the same keys, each side makes keys only
// once, and the exchange messages stay available.
func TestKeyExchanges_RoleFlow(t *testing.T) {
	t.Parallel()

	for _, kxt := range allKeyExchangeTypes {
		t.Run(string(kxt), func(t *testing.T) {
			t.Parallel()

			if !kxt.IsValid() {
				t.Fatalf("IsValid() = false")
			}
			initiator, responder, initiatorKM, responderKM := runKeyExchange(t, kxt)
			if initiator.Type() != kxt || responder.Type() != kxt {
				t.Fatalf("Type() = %q and %q", initiator.Type(), responder.Type())
			}
			if !bytes.Equal(mustDeriveKey(t, initiatorKM), mustDeriveKey(t, responderKM)) {
				t.Fatalf("the initiator and the responder derive different keys")
			}

			for name, kx := range map[string]KeyExchange{"initiator": initiator, "responder": responder} {
				msg := mustExchangeMsg(t, kx)
				if _, err := kx.MakeKeys(msg, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrCannotReuse) {
					t.Fatalf("%s: second MakeKeys = %v, want ErrCannotReuse", name, err)
				}
			}
		})
	}
}

// TestKeyExchanges_Burn checks that a burned key exchange of any type, in
// either role, fails with ErrBurned, before and after MakeKeys.
func TestKeyExchanges_Burn(t *testing.T) {
	t.Parallel()

	for _, kxt := range allKeyExchangeTypes {
		peerMsg := mustExchangeMsg(t, newKeyExchange(t, kxt, false))
		initiator, responder, _, _ := runKeyExchange(t, kxt)
		for name, kx := range map[string]KeyExchange{
			"initiator before MakeKeys": newKeyExchange(t, kxt, false),
			"responder before MakeKeys": newKeyExchange(t, kxt, true),
			"initiator after MakeKeys":  initiator,
			"responder after MakeKeys":  responder,
		} {
			kx.Burn()
			if _, err := kx.ExchangeMsg(); !errors.Is(err, ErrBurned) {
				t.Fatalf("%s %s: ExchangeMsg after Burn = %v, want ErrBurned", kxt, name, err)
			}
			if _, err := kx.MakeKeys(peerMsg, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrBurned) {
				t.Fatalf("%s %s: MakeKeys after Burn = %v, want ErrBurned", kxt, name, err)
			}
		}
	}
}

// TestKeyExchanges_ConcurrentUse checks with -race that a key exchange of any
// type, in either role, makes keys only once when called concurrently, and
// stays safe to use while it is burned.
func TestKeyExchanges_ConcurrentUse(t *testing.T) {
	t.Parallel()

	for _, kxt := range allKeyExchangeTypes {
		t.Run(string(kxt), func(t *testing.T) {
			t.Parallel()

			// The responder gets the initiator's public key, the initiator a
			// reply made for it.
			initiator := newKeyExchange(t, kxt, false)
			initiatorMsg := mustExchangeMsg(t, initiator)
			reply := mustReply(t, kxt, initiatorMsg)

			for kx, msg := range map[KeyExchange][]byte{newKeyExchange(t, kxt, true): initiatorMsg, initiator: reply} {
				var successes atomic.Int32
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						switch _, err := kx.MakeKeys(msg, KeyMakerTypeHKDFSHA512); {
						case err == nil:
							successes.Add(1)
						case !errors.Is(err, ErrCannotReuse) && !errors.Is(err, ErrBurned):
							t.Errorf("MakeKeys: %v, want nil, ErrCannotReuse or ErrBurned", err)
						}
					})
					wg.Go(func() {
						if _, err := kx.ExchangeMsg(); err != nil && !errors.Is(err, ErrBurned) && !errors.Is(err, errNoReplyYet) {
							t.Errorf("ExchangeMsg: %v", err)
						}
					})
				}
				wg.Go(kx.Burn)
				wg.Wait()
				if n := successes.Load(); n > 1 {
					t.Fatalf("MakeKeys succeeded %d times, want at most once", n)
				}
			}
		})
	}
}

// hybridKEMTypes lists the hybrid KEM key exchange types.
var hybridKEMTypes = []KeyExchangeType{KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384}

// TestHybridKEM_ResponderHasNoMsgBeforeMakeKeys checks that a responder has no
// exchange message before MakeKeys, as its message is its reply.
func TestHybridKEM_ResponderHasNoMsgBeforeMakeKeys(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		if msg, err := newKeyExchange(t, kxt, true).ExchangeMsg(); !errors.Is(err, errNoReplyYet) || msg != nil {
			t.Fatalf("%s: ExchangeMsg before MakeKeys = %x, %v; want nil, errNoReplyYet", kxt, msg, err)
		}
	}
}

// TestHybridKEM_RejectsInvalidMessages checks that malformed exchange messages
// fail with ErrInvalidFormat in both roles, and leave the key exchange unused.
func TestHybridKEM_RejectsInvalidMessages(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		initiator := newKeyExchange(t, kxt, false)
		initiatorMsg := mustExchangeMsg(t, initiator)
		responder := newKeyExchange(t, kxt, true)
		reply := mustReply(t, kxt, initiatorMsg)

		badPublicKeys := map[string][]byte{
			"empty":     nil,
			"truncated": initiatorMsg[:len(initiatorMsg)-1],
			"extended":  append(bytes.Clone(initiatorMsg), 0),
			// 0xFF bytes are ML-KEM coefficients above the modulus.
			"garbage": bytes.Repeat([]byte{0xFF}, len(initiatorMsg)),
		}
		if kxt == KeyExchangeTypeMLKEM1024P384 {
			// The public key ends with the P-384 point; flipping its last bit
			// moves it off the curve.
			offCurve := bytes.Clone(initiatorMsg)
			offCurve[len(offCurve)-1] ^= 1
			badPublicKeys["off-curve P-384 point"] = offCurve
		}
		for name, msg := range badPublicKeys {
			if _, err := responder.MakeKeys(msg, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("%s: responder MakeKeys(%s) = %v, want ErrInvalidFormat", kxt, name, err)
			}
		}
		for name, msg := range map[string][]byte{
			"empty":     nil,
			"truncated": reply[:len(reply)-1],
			"extended":  append(bytes.Clone(reply), 0),
		} {
			if _, err := initiator.MakeKeys(msg, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("%s: initiator MakeKeys(%s) = %v, want ErrInvalidFormat", kxt, name, err)
			}
		}

		// Both are still unused.
		mustMakeKeys(t, responder, initiatorMsg)
		mustMakeKeys(t, initiator, reply)
	}
}

// TestHybridKEM_RejectsZeroMLKEMKey checks that a responder rejects a public
// key whose ML-KEM t̂ is all zeros, as a cleared buffer holds, although
// crypto/hpke accepts it, and a cleared buffer itself: with ErrZeroKey where
// its curve part parses, as every X25519 part does, also the low-order point
// of zeros, and as malformed where zeros are no point of the curve.
func TestHybridKEM_RejectsZeroMLKEMKey(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		msg := mustExchangeMsg(t, newKeyExchange(t, kxt, false))
		responder := newKeyExchange(t, kxt, true)
		zeroed := bytes.Clone(msg)
		clear(zeroed[:responder.(*HybridKEMKeyExchange).mlkemKeySize])
		if _, err := responder.MakeKeys(zeroed, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrZeroKey) {
			t.Fatalf("%s: MakeKeys with a zero ML-KEM key = %v, want ErrZeroKey", kxt, err)
		}
		wantCleared := ErrZeroKey
		if kxt == KeyExchangeTypeMLKEM1024P384 {
			wantCleared = ErrInvalidFormat // Zeros are no P-384 point.
		}
		if _, err := responder.MakeKeys(make([]byte, len(msg)), KeyMakerTypeHKDFSHA512); !errors.Is(err, wantCleared) {
			t.Fatalf("%s: MakeKeys with a cleared buffer = %v, want %v", kxt, err, wantCleared)
		}
		mustMakeKeys(t, responder, msg)
	}
}

// TestXWing_RejectsLowOrderX25519 checks that MLKEM768-X25519 rejects an
// X25519 part that is a low-order point, in the initiator's public key and in
// the reply, and stays unused, like X25519 itself.
func TestXWing_RejectsLowOrderX25519(t *testing.T) {
	t.Parallel()

	initiator := newKeyExchange(t, KeyExchangeTypeMLKEM768X25519, false)
	initiatorMsg := mustExchangeMsg(t, initiator)
	reply := mustReply(t, KeyExchangeTypeMLKEM768X25519, initiatorMsg)

	// The X25519 part is the last 32 bytes of both messages.
	responder := newKeyExchange(t, KeyExchangeTypeMLKEM768X25519, true)
	for pointName, lowOrder := range x25519LowOrderPoints(t) {
		for name, kx := range map[string]KeyExchange{"responder": responder, "initiator": initiator} {
			msg := bytes.Clone(initiatorMsg)
			if kx == initiator {
				msg = bytes.Clone(reply)
			}
			copy(msg[len(msg)-32:], lowOrder)
			if _, err := kx.MakeKeys(msg, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("%s: MakeKeys with X25519 point %s = %v, want ErrInvalidFormat", name, pointName, err)
			}
		}
	}
	mustMakeKeys(t, responder, initiatorMsg)
	mustMakeKeys(t, initiator, reply)
}

// TestHybridKEM_WeakMLKEMKeys pins what HybridKEMKeyExchange documents of the
// weak ML-KEM public keys that a responder does not detect: it accepts a key
// whose polynomials are all the constant 1, and anyone computes the ML-KEM
// shared secret from its reply alone, so that only the curve protects the
// keys. The message read from the reply's ciphertext, without a private key,
// encapsulates to that ciphertext again, and so to its shared secret.
func TestHybridKEM_WeakMLKEMKeys(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		// The constant 1 is the pair (1, 0) in t̂, of 12 bits each.
		weak := mustExchangeMsg(t, newKeyExchange(t, kxt, false))
		for i := 0; i < newHybridKEMKeyExchange(kxt).mlkemKeySize; i += 3 {
			copy(weak[i:], []byte{1, 0, 0})
		}
		responder := newKeyExchange(t, kxt, true)
		if _, err := responder.MakeKeys(weak, KeyMakerTypeHKDFSHA512); err != nil {
			t.Fatalf("%s: MakeKeys with a weak ML-KEM key = %v, which is documented to pass", kxt, err)
		}
		reply := mustExchangeMsg(t, responder)

		// Both messages start with their ML-KEM part. A coefficient of v has
		// 4 bits in ML-KEM-768 and 5 in ML-KEM-1024.
		var secret, ciphertext, again []byte
		var err error
		if kxt == KeyExchangeTypeMLKEM1024P384 {
			var key *mlkem.EncapsulationKey1024
			if key, err = mlkem.NewEncapsulationKey1024(weak[:mlkem.EncapsulationKeySize1024]); err == nil {
				ciphertext = reply[:mlkem.CiphertextSize1024]
				secret, again, err = mlkemtest.Encapsulate1024(key, mlkemMessageForSmallKey(ciphertext, 5))
			}
		} else {
			var key *mlkem.EncapsulationKey768
			if key, err = mlkem.NewEncapsulationKey768(weak[:mlkem.EncapsulationKeySize768]); err == nil {
				ciphertext = reply[:mlkem.CiphertextSize768]
				secret, again, err = mlkemtest.Encapsulate768(key, mlkemMessageForSmallKey(ciphertext, 4))
			}
		}
		if err != nil || len(secret) != mlkem.SharedKeySize || !bytes.Equal(again, ciphertext) {
			t.Fatalf("%s: the message read from the reply does not give its ML-KEM ciphertext again: %v", kxt, err)
		}
	}
}

// mlkemMessageForSmallKey returns the message that an ML-KEM ciphertext
// encapsulates, read from the ciphertext alone, which works for a public key
// with a small t, such as the constant 1. The ciphertext ends with v, of 256
// coefficients of the given bits: the message's bit times half the modulus,
// plus t times small numbers and a small error (FIPS 203, Algorithm 14), so
// with a small t, a coefficient nearer to half the modulus than to 0 is a 1.
func mlkemMessageForSmallKey(ciphertext []byte, bits int) []byte {
	v := ciphertext[len(ciphertext)-256*bits/8:]
	msg := make([]byte, 32)
	for i := range 256 {
		// The bits of a coefficient follow those of the one before it, the
		// low ones first.
		var c int
		for b := range bits {
			pos := i*bits + b
			c |= int(v[pos/8]>>(pos%8)&1) << b
		}
		// Of the 2^bits steps around the modulus, the middle half is nearer
		// to half of it.
		if quarter := 1 << (bits - 2); c >= quarter && c < 3*quarter {
			msg[i/8] |= 1 << (i % 8)
		}
	}
	return msg
}

// TestHybridKEM_UndetectedChanges pins what a KEM key exchange cannot detect,
// as its documentation states, so that authenticating the exchange is needed:
// a changed or random reply gives the initiator a different key without an
// error, and two MLKEM1024-P384 initiators get different keys without an
// error. The P-384 part of a reply is checked, as is a wrong size.
func TestHybridKEM_UndetectedChanges(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		initiator := newKeyExchange(t, kxt, false)
		initiatorMsg := mustExchangeMsg(t, initiator)
		responder := newKeyExchange(t, kxt, true)
		want := mustDeriveKey(t, mustMakeKeys(t, responder, initiatorMsg))
		reply := mustExchangeMsg(t, responder)

		// A changed ML-KEM ciphertext, at the start of the reply, given to
		// the initiator that the reply answers: any other initiator gets a
		// different key from the unchanged reply too.
		changed := bytes.Clone(reply)
		changed[0] ^= 1
		if key := mustDeriveKey(t, mustMakeKeys(t, initiator, changed)); bytes.Equal(key, want) {
			t.Fatalf("%s: a changed reply gives the same key", kxt)
		}
	}

	// X-Wing accepts any reply whose X25519 part is not a low-order point.
	random := NewSecret(1120)
	if _, err := newKeyExchange(t, KeyExchangeTypeMLKEM768X25519, false).MakeKeys(random, KeyMakerTypeHKDFSHA512); err != nil {
		t.Fatalf("X-Wing: random reply: %v", err)
	}

	// MLKEM1024-P384 checks the P-384 point at the end of the reply.
	initiator := newKeyExchange(t, KeyExchangeTypeMLKEM1024P384, false)
	offCurve := mustReply(t, KeyExchangeTypeMLKEM1024P384, mustExchangeMsg(t, initiator))
	offCurve[len(offCurve)-1] ^= 1
	if _, err := initiator.MakeKeys(offCurve, KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("MLKEM1024-P384: reply with an off-curve point = %v, want ErrInvalidFormat", err)
	}

	// Two initiators: X-Wing public keys and replies differ in size, while
	// MLKEM1024-P384 ones do not, so both sides succeed with different keys.
	for kxt, wantErr := range map[KeyExchangeType]bool{KeyExchangeTypeMLKEM768X25519: true, KeyExchangeTypeMLKEM1024P384: false} {
		a, b := newKeyExchange(t, kxt, false), newKeyExchange(t, kxt, false)
		msgA, msgB := mustExchangeMsg(t, a), mustExchangeMsg(t, b)
		kmA, errA := a.MakeKeys(msgB, KeyMakerTypeHKDFSHA512)
		kmB, errB := b.MakeKeys(msgA, KeyMakerTypeHKDFSHA512)
		switch {
		case wantErr && (!errors.Is(errA, ErrInvalidFormat) || !errors.Is(errB, ErrInvalidFormat)):
			t.Fatalf("%s: two initiators = %v, %v; want ErrInvalidFormat", kxt, errA, errB)
		case !wantErr && (errA != nil || errB != nil):
			t.Fatalf("%s: two initiators = %v, %v; want no error", kxt, errA, errB)
		case !wantErr && bytes.Equal(mustDeriveKey(t, kmA), mustDeriveKey(t, kmB)):
			t.Fatalf("%s: two initiators derive the same key", kxt)
		}
	}
}

// TestHybridKEM_FailedKeyMakerLeavesUnused checks that a MakeKeys that fails
// on the key maker type leaves the key exchange unused, in both roles.
func TestHybridKEM_FailedKeyMakerLeavesUnused(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		initiator := newKeyExchange(t, kxt, false)
		initiatorMsg := mustExchangeMsg(t, initiator)
		responder := newKeyExchange(t, kxt, true)
		if _, err := responder.MakeKeys(initiatorMsg, KeyMakerType("invalid")); err == nil {
			t.Fatalf("%s: responder MakeKeys with an invalid key maker type succeeded", kxt)
		}
		mustMakeKeys(t, responder, initiatorMsg)
		reply := mustExchangeMsg(t, responder)

		if _, err := initiator.MakeKeys(reply, KeyMakerType("invalid")); err == nil {
			t.Fatalf("%s: initiator MakeKeys with an invalid key maker type succeeded", kxt)
		}
		mustMakeKeys(t, initiator, reply)
	}
}

// TestHybridKEM_DropsKeys checks that an initiator drops its private key after
// a successful MakeKeys, for forward secrecy, and still sends its public key,
// and that Burn drops the private key and the exchange message in both roles,
// before and after MakeKeys.
func TestHybridKEM_DropsKeys(t *testing.T) {
	t.Parallel()

	for _, kxt := range hybridKEMTypes {
		initiator := newKeyExchange(t, kxt, false)
		msg := mustExchangeMsg(t, initiator)
		responder := newKeyExchange(t, kxt, true)
		mustMakeKeys(t, responder, msg)
		mustMakeKeys(t, initiator, mustExchangeMsg(t, responder))
		if initiator.(*HybridKEMKeyExchange).privKey != nil {
			t.Errorf("%s: initiator kept its private key after MakeKeys", kxt)
		}
		if after := mustExchangeMsg(t, initiator); !bytes.Equal(after, msg) {
			t.Errorf("%s: initiator's exchange message changed after MakeKeys", kxt)
		}

		for _, kx := range []KeyExchange{initiator, responder, newKeyExchange(t, kxt, false), newKeyExchange(t, kxt, true)} {
			kx.Burn()
			if hke := kx.(*HybridKEMKeyExchange); hke.privKey != nil || hke.msg != nil {
				t.Errorf("%s: Burn kept the private key or the exchange message", kxt)
			}
		}
	}
}

// TestHybridKEM_ZeroValue checks that a zero HybridKEMKeyExchange fails with
// ErrBurned instead of panicking.
func TestHybridKEM_ZeroValue(t *testing.T) {
	t.Parallel()

	var kx HybridKEMKeyExchange
	if _, err := kx.ExchangeMsg(); !errors.Is(err, ErrBurned) {
		t.Fatalf("ExchangeMsg = %v, want ErrBurned", err)
	}
	if _, err := kx.MakeKeys(make([]byte, 1120), KeyMakerTypeHKDFSHA512); !errors.Is(err, ErrBurned) {
		t.Fatalf("MakeKeys = %v, want ErrBurned", err)
	}
	kx.Burn()
}
