package crop

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"slices"
	"sync"
)

// KeyExchangeType identifies a key exchange algorithm.
type KeyExchangeType string

const (
	// KeyExchangeTypeX25519 is the X25519 Diffie-Hellman key exchange.
	KeyExchangeTypeX25519 KeyExchangeType = "X25519"
)

// IsValid returns whether this key exchange type is supported.
func (kmt KeyExchangeType) IsValid() bool {
	switch kmt {
	case KeyExchangeTypeX25519:
		return true
	}
	return false
}

// NewKeyExchange creates a new key exchange instance of the specified type.
func NewKeyExchange(kmt KeyExchangeType) (KeyExchange, error) {
	return kmt.New()
}

func (kmt KeyExchangeType) New() (KeyExchange, error) {
	if !kmt.IsValid() {
		return nil, fmt.Errorf("invalid key exchange type: %q", kmt)
	}

	switch kmt {
	case KeyExchangeTypeX25519:
		privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &X25519KeyExchange{
			privKey: privKey,
			pubKey:  privKey.PublicKey().Bytes(),
		}, nil

	default:
		return nil, fmt.Errorf("key exchange type %s not yet implemented", kmt)
	}
}

func (kxt KeyExchangeType) String() string {
	return string(kxt)
}

// KeyExchange performs key agreement between two parties.
type KeyExchange interface {
	// Type returns the key exchange algorithm type.
	Type() KeyExchangeType
	// ExchangeMsg returns the public key to send to the peer.
	ExchangeMsg() ([]byte, error)
	// MakeKeys derives shared keys from the peer's public key.
	// It succeeds only once per key exchange.
	MakeKeys(exchMsg []byte, keyMakerType KeyMakerType) (KeyMaker, error)
	// Burn makes the key exchange unusable: it fails with ErrBurned
	// afterwards. Key material is cleared or released for garbage collection
	// where possible; Go cannot guarantee wiping every copy from memory.
	Burn()
}

// X25519KeyExchange implements KeyExchange using X25519.
type X25519KeyExchange struct {
	lock    sync.Mutex
	privKey *ecdh.PrivateKey
	// pubKey keeps ExchangeMsg working after MakeKeys drops the private key.
	pubKey []byte
	used   bool // Prevents key reuse for security
}

func (xke *X25519KeyExchange) Type() KeyExchangeType {
	return KeyExchangeTypeX25519
}

func (xke *X25519KeyExchange) ExchangeMsg() ([]byte, error) {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	if xke.pubKey == nil {
		return nil, ErrBurned
	}
	return bytes.Clone(xke.pubKey), nil
}

func (xke *X25519KeyExchange) MakeKeys(exchMsg []byte, keyMakerType KeyMakerType) (KeyMaker, error) {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	// Check for Burn first: a successful MakeKeys also drops the private key,
	// so only the cleared public key tells that the key exchange was burned.
	switch {
	case xke.pubKey == nil:
		return nil, ErrBurned
	case xke.used:
		return nil, ErrCannotReuse
	}

	remotePubKey, err := ecdh.X25519().NewPublicKey(exchMsg)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := xke.privKey.ECDH(remotePubKey)
	if err != nil {
		return nil, err
	}

	// Bind the key material to both public keys, as several public keys lead to
	// the same shared secret (RFC 7748, Section 7). Sort them, so that both
	// sides use the same order.
	lowPubKey, highPubKey := xke.pubKey, remotePubKey.Bytes()
	if bytes.Compare(lowPubKey, highPubKey) > 0 {
		lowPubKey, highPubKey = highPubKey, lowPubKey
	}
	keyMaterial := slices.Concat(sharedSecret, lowPubKey, highPubKey)
	clear(sharedSecret)

	keyMaker, err := keyMakerType.New(keyMaterial)
	if err != nil {
		clear(keyMaterial)
		return nil, err
	}

	xke.used = true
	// The private key can never derive keys again, so drop it for forward
	// secrecy; the cached public key keeps ExchangeMsg working.
	xke.privKey = nil
	return keyMaker, nil
}

func (xke *X25519KeyExchange) Burn() {
	xke.lock.Lock()
	defer xke.lock.Unlock()

	// The ecdh package cannot clear private keys, so drop the reference instead.
	xke.privKey = nil
	xke.pubKey = nil
}
