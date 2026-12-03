package crop

// Note: LLM-Generated.

import (
	"bytes"
	"crypto/ecdh"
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

func TestX25519_MakeKeys_ErrOnInvalidRemotePubKey(t *testing.T) {
	t.Parallel()

	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange error: %v", err)
	}

	var dummyKMT KeyMakerType // zero value; should not be reached for invalid exchMsg
	_, err = ke.MakeKeys([]byte("short"), dummyKMT)
	if err == nil {
		t.Fatalf("expected error when passing invalid remote public key bytes")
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
	if _, err := ke.MakeKeys(make([]byte, 32), KeyMakerTypeBlake3); !errors.Is(err, ErrBurned) {
		t.Fatalf("MakeKeys after Burn: expected ErrBurned, got %v", err)
	}
}

// TestX25519_BurnAfterMakeKeys checks that MakeKeys fails with ErrBurned, not
// ErrCannotReuse, once a used key exchange is burned.
func TestX25519_BurnAfterMakeKeys(t *testing.T) {
	t.Parallel()

	ke, _ := newX25519(t)
	_, peerMsg := newX25519(t)
	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBlake3); err != nil {
		t.Fatalf("MakeKeys error: %v", err)
	}

	ke.Burn()
	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBlake3); !errors.Is(err, ErrBurned) {
		t.Fatalf("MakeKeys after Burn: expected ErrBurned, got %v", err)
	}
}

// TestX25519_DropsPrivateKeyAfterMakeKeys checks that a successful MakeKeys
// drops the private key for forward secrecy, while ExchangeMsg keeps working.
func TestX25519_DropsPrivateKeyAfterMakeKeys(t *testing.T) {
	t.Parallel()

	ke, msg := newX25519(t)
	_, peerMsg := newX25519(t)

	if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBlake3); err != nil {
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

	aliceKM, err := alice.MakeKeys(bobMsg, KeyMakerTypeBlake3)
	if err != nil {
		t.Fatalf("alice.MakeKeys error: %v", err)
	}
	bobKM, err := bob.MakeKeys(aliceMsg, KeyMakerTypeBlake3)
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
		if got := km.(*Blake3Keymaker).material; !bytes.Equal(got, wantMaterial) {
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
	if _, err := alice.MakeKeys(bobMsg, KeyMakerTypeBlake3); !errors.Is(err, ErrCannotReuse) {
		t.Fatalf("expected ErrCannotReuse, got %v", err)
	}
	// The exchange message is still available after making keys.
	if msg, err := alice.ExchangeMsg(); err != nil || !bytes.Equal(msg, aliceMsg) {
		t.Fatalf("ExchangeMsg after MakeKeys = %x, %v; want %x", msg, err, aliceMsg)
	}
}

func TestX25519_MakeKeys_RejectsLowOrderPublicKey(t *testing.T) {
	t.Parallel()

	ke, err := NewKeyExchange(KeyExchangeTypeX25519)
	if err != nil {
		t.Fatalf("NewKeyExchange error: %v", err)
	}
	// The all-zero public key is a low-order point that leads to an all-zero shared secret.
	if _, err := ke.MakeKeys(make([]byte, 32), KeyMakerTypeBlake3); err == nil {
		t.Fatalf("expected error for low-order public key")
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
				_, err := ke.MakeKeys(peerMsg, KeyMakerTypeBlake3)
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
			if _, err := ke.MakeKeys(peerMsg, KeyMakerTypeBlake3); err != nil && !errors.Is(err, ErrBurned) {
				t.Errorf("MakeKeys: expected ErrBurned, got %v", err)
			}
		})
		wg.Go(ke.Burn)
		wg.Wait()
	}
}
