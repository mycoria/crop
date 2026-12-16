package crop

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestStoredKey_IsTypeAndFindStoredKeyType(t *testing.T) {
	t.Parallel()

	sk := &StoredKey{Type: "ED25519"}
	if !sk.IsType("ed25519") || sk.IsType("X25519") {
		t.Fatalf("IsType does not match case insensitively")
	}
	if found, ok := FindStoredKeyType(sk, AllKeyPairTypes()); !ok || found != KeyPairTypeEd25519 {
		t.Fatalf("FindStoredKeyType = %q, %v; want %q, true", found, ok, KeyPairTypeEd25519)
	}
	if found, ok := FindStoredKeyType(&StoredKey{Type: "RSA"}, AllKeyPairTypes()); ok || found != "" {
		t.Fatalf("FindStoredKeyType = %q, %v; want \"\", false", found, ok)
	}
}

func TestStoredKey_JSONRoundTrip(t *testing.T) {
	t.Parallel()

	sk := &StoredKey{Type: string(KeyPairTypeEd25519), IsPrivate: true, Key: []byte{1, 2, 3}}
	data, err := sk.JSON()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyFromJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sk, loaded) {
		t.Fatalf("loaded %s, want %s", loaded.Text(), sk.Text())
	}
}

// TestStoredKey_Burn checks that Burn clears the key, also through a copy of
// the slice that held it, and makes Bytes, JSON and LoadKeyPair fail with
// ErrBurned, so that a burned stored key is neither encoded nor loaded; that
// Text then encodes no key; and that a second Burn does no harm.
func TestStoredKey_Burn(t *testing.T) {
	t.Parallel()

	for _, kpt := range AllKeyPairTypes() {
		t.Run(string(kpt), func(t *testing.T) {
			t.Parallel()

			stored, err := mustNewKeyPair(t, kpt).Export()
			if err != nil {
				t.Fatal(err)
			}
			key := stored.Key

			stored.Burn()

			if !allZero(key) || stored.Key != nil {
				t.Errorf("Burn leaves the key: %x, %x", key, stored.Key)
			}
			if _, err := stored.Bytes(); !errors.Is(err, ErrBurned) {
				t.Errorf("Bytes after Burn = %v, want ErrBurned", err)
			}
			if _, err := stored.JSON(); !errors.Is(err, ErrBurned) {
				t.Errorf("JSON after Burn = %v, want ErrBurned", err)
			}
			if _, err := LoadKeyPair(stored); !errors.Is(err, ErrBurned) {
				t.Errorf("LoadKeyPair after Burn = %v, want ErrBurned", err)
			}
			if got, want := stored.Text(), string(kpt)+":private:"; got != want {
				t.Errorf("Text after Burn = %q, want %q", got, want)
			}
			stored.Burn()
		})
	}
}

func TestLoadKey_RejectsInvalidData(t *testing.T) {
	t.Parallel()

	emptyKey, err := cbor.Marshal(&StoredKey{Type: string(KeyPairTypeEd25519)})
	if err != nil {
		t.Fatal(err)
	}
	valid, err := (&StoredKey{Type: string(KeyPairTypeEd25519), Key: []byte{1}}).Bytes()
	if err != nil {
		t.Fatal(err)
	}

	for name, load := range map[string]func() (*StoredKey, error){
		"text too few parts":  func() (*StoredKey, error) { return LoadKeyFromText("Ed25519:public") },
		"text too many parts": func() (*StoredKey, error) { return LoadKeyFromText("Ed25519:public:2:3") },
		"text empty type":     func() (*StoredKey, error) { return LoadKeyFromText(":public:2") },
		"text bad visibility": func() (*StoredKey, error) { return LoadKeyFromText("Ed25519:secret:2") },
		"text bad base58":     func() (*StoredKey, error) { return LoadKeyFromText("Ed25519:public:0OIl") },
		"text empty key":      func() (*StoredKey, error) { return LoadKeyFromText("Ed25519:public:") },
		"text oversized": func() (*StoredKey, error) {
			return LoadKeyFromText("Ed25519:public:" + strings.Repeat("1", maxKeyTextSize))
		},
		"bytes invalid":       func() (*StoredKey, error) { return LoadKeyFromBytes([]byte{0xFF}) },
		"bytes empty key":     func() (*StoredKey, error) { return LoadKeyFromBytes(emptyKey) },
		"bytes trailing data": func() (*StoredKey, error) { return LoadKeyFromBytes(append(valid, 0)) },
		"json invalid":        func() (*StoredKey, error) { return LoadKeyFromJSON([]byte("{")) },
		"json empty type":     func() (*StoredKey, error) { return LoadKeyFromJSON([]byte(`{"k":"AQ=="}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sk, err := load()
			if err == nil || sk != nil {
				t.Fatalf("expected error, got %v, %v", sk, err)
			}
			if !errors.Is(err, ErrInvalidFormat) && !errors.Is(err, ErrInvalidKeyPairType) {
				t.Fatalf("expected ErrInvalidFormat or ErrInvalidKeyPairType, got %v", err)
			}
		})
	}
}
