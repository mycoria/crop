package crop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestStoredKey_IsTypeAndFindStoredKeyType(t *testing.T) {
	t.Parallel()

	sk := NewStoredKey("ED25519", false, nil)
	if !sk.IsType("ed25519") || sk.IsType("X25519") {
		t.Fatalf("IsType does not match case insensitively")
	}
	if found, ok := FindStoredKeyType(sk, AllKeyPairTypes()); !ok || found != KeyPairTypeEd25519 {
		t.Fatalf("FindStoredKeyType = %q, %v; want %q, true", found, ok, KeyPairTypeEd25519)
	}
	if found, ok := FindStoredKeyType(NewStoredKey("RSA", false, nil), AllKeyPairTypes()); ok || found != "" {
		t.Fatalf("FindStoredKeyType = %q, %v; want \"\", false", found, ok)
	}
}

func TestStoredKey_JSONRoundTrip(t *testing.T) {
	t.Parallel()

	sk := NewStoredKey(string(KeyPairTypeEd25519), true, []byte{1, 2, 3})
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
// the slice that held it, and makes Bytes, JSON, the marshalers, the
// unmarshalers and LoadKeyPair fail with ErrBurned, also for a copy of the
// stored key made before, so that a burned stored key is neither encoded nor
// loaded, nor made usable again by decoding into it; that Text then encodes
// no key; and that a second Burn does no harm.
func TestStoredKey_Burn(t *testing.T) {
	t.Parallel()

	for _, kpt := range AllKeyPairTypes() {
		t.Run(string(kpt), func(t *testing.T) {
			t.Parallel()

			stored, err := mustNewKeyPair(t, kpt).Export()
			if err != nil {
				t.Fatal(err)
			}
			key := *stored.secret.key
			stored.Burn()
			if !allZero(key) {
				t.Errorf("Burn leaves the key: %x", key)
			}
			stored.Burn()
		})
	}

	exported, err := mustNewKeyPair(t, KeyPairTypeEd25519).Export()
	if err != nil {
		t.Fatal(err)
	}
	validJSON, err := exported.JSON()
	if err != nil {
		t.Fatal(err)
	}
	validCBOR, err := exported.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	burnedCopy := *exported
	exported.Burn()
	for _, tc := range []struct {
		name   string
		stored *StoredKey
		text   string
	}{
		{name: "burned", stored: exported, text: "Ed25519:private:"},
		{name: "copy made before Burn", stored: &burnedCopy, text: "Ed25519:private:"},
		{name: "zero", stored: &StoredKey{}, text: ":public:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.name == "zero" {
				tc.stored.Burn() // Changes the fields of the zero value.
			}
			if key := tc.stored.Key(); key != nil {
				t.Errorf("Key after Burn = %x, want nil", key)
			}
			if got := tc.stored.Text(); got != tc.text {
				t.Errorf("Text after Burn = %q, want %q", got, tc.text)
			}
			for name, encode := range map[string]func() ([]byte, error){
				"Bytes":       tc.stored.Bytes,
				"JSON":        tc.stored.JSON,
				"MarshalCBOR": tc.stored.MarshalCBOR,
				"MarshalJSON": tc.stored.MarshalJSON,
			} {
				if data, err := encode(); !errors.Is(err, ErrBurned) {
					t.Errorf("%s after Burn = %x, %v; want ErrBurned", name, data, err)
				}
			}
			if _, err := LoadKeyPair(tc.stored); !errors.Is(err, ErrBurned) {
				t.Errorf("LoadKeyPair after Burn = %v, want ErrBurned", err)
			}
			if err := tc.stored.UnmarshalJSON(validJSON); !errors.Is(err, ErrBurned) {
				t.Errorf("UnmarshalJSON after Burn = %v, want ErrBurned", err)
			}
			if err := tc.stored.UnmarshalCBOR(validCBOR); !errors.Is(err, ErrBurned) {
				t.Errorf("UnmarshalCBOR after Burn = %v, want ErrBurned", err)
			}
		})
	}
}

// TestStoredKey_WithoutKey checks that a stored key without a key, which a
// literal makes, encodes no key and does not load: it fails as an empty key
// does, not as a burned one.
func TestStoredKey_WithoutKey(t *testing.T) {
	t.Parallel()

	stored := &StoredKey{Type: string(KeyPairTypeEd25519)}
	if key := stored.Key(); key != nil {
		t.Errorf("Key = %x, want nil", key)
	}
	if got, want := stored.Text(), "Ed25519:public:"; got != want {
		t.Errorf("Text = %q, want %q", got, want)
	}
	if data, err := stored.JSON(); err != nil || string(data) != `{"t":"Ed25519"}` {
		t.Errorf("JSON = %s, %v; want {\"t\":\"Ed25519\"}", data, err)
	}
	if _, err := LoadKeyPair(stored); err == nil || errors.Is(err, ErrBurned) {
		t.Errorf("LoadKeyPair = %v, want an error other than ErrBurned", err)
	}
}

// TestStoredKey_CopiesKey checks that NewStoredKey copies the key it gets and
// Key returns a copy, so that a caller who clears its own slice, as it
// should, changes no stored key, and one who changes a returned key changes
// no key that is loaded later.
func TestStoredKey_CopiesKey(t *testing.T) {
	t.Parallel()

	key := []byte{1, 2, 3}
	stored := NewStoredKey(string(KeyPairTypeEd25519), true, key)
	clear(key)
	got := stored.Key()
	if !reflect.DeepEqual(got, []byte{1, 2, 3}) {
		t.Fatalf("Key = %x after clearing the slice given to NewStoredKey, want 010203", got)
	}
	clear(got)
	if got := stored.Key(); !reflect.DeepEqual(got, []byte{1, 2, 3}) {
		t.Fatalf("Key = %x after clearing a key that Key returned, want 010203", got)
	}
}

// TestStoredKey_EncodedInValue checks that encoding/json and CBOR encode a
// StoredKey inside a value of the caller's, by value and through a pointer,
// with its key and as Bytes and JSON encode it alone, and decode it back;
// that decoding replaces a stored key as a whole, also its key, but not the
// key of a copy made before; that null leaves a stored key as it is; that
// decoding into a struct that embeds a nil *StoredKey fails rather than
// panics; and that a burned one makes the encoding fail. Without the
// marshalers, both would encode it without its key, and a caller would store
// a private key that it cannot load.
func TestStoredKey_EncodedInValue(t *testing.T) {
	t.Parallel()

	type holder struct {
		Value   StoredKey  `cbor:"v" json:"v"`
		Pointer *StoredKey `cbor:"p" json:"p"`
	}
	stored := NewStoredKey("Ed25519", true, []byte{1, 2, 3})
	want := stored.Text()
	for _, tc := range []struct {
		name      string
		encode    func(any) ([]byte, error)
		decode    func([]byte, any) error
		storedKey func() ([]byte, error)
		null      [][]byte
		number    []byte
	}{
		{name: "json", encode: json.Marshal, decode: json.Unmarshal, storedKey: stored.JSON, null: [][]byte{[]byte("null")}, number: []byte("1")},
		{name: "cbor", encode: cbor.Marshal, decode: cbor.Unmarshal, storedKey: stored.Bytes, null: [][]byte{{0xf6}, {0xf7}}, number: []byte{0x01}}, // null and undefined
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			data, err := tc.encode(holder{Value: *stored, Pointer: stored})
			if err != nil {
				t.Fatal(err)
			}
			alone, err := tc.storedKey()
			if err != nil {
				t.Fatal(err)
			}
			if n := bytes.Count(data, alone); n != 2 {
				t.Errorf("holder encodes as %x, which holds the stored key's own encoding %x %d times, want 2", data, alone, n)
			}
			var decoded holder
			if err := tc.decode(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Value.Text() != want || decoded.Pointer.Text() != want {
				t.Errorf("decodes as %q and %q, want %q", decoded.Value.Text(), decoded.Pointer.Text(), want)
			}

			for _, null := range tc.null {
				kept := *stored
				if err := tc.decode(null, &kept); err != nil || kept.Text() != want {
					t.Errorf("%x decodes into a stored key as %v and leaves %q, want nil and %q", null, err, kept.Text(), want)
				}
			}
			kept := *stored
			if err := tc.decode(tc.number, &kept); err == nil || kept.Text() != want {
				t.Errorf("a number decodes into a stored key as %v and leaves %q, want an error and %q", err, kept.Text(), want)
			}

			// Decoding a stored key with only a type into a copy of stored
			// leaves it no key, and leaves stored its key.
			typeOnly, err := tc.encode(map[string]string{"t": "X"})
			if err != nil {
				t.Fatal(err)
			}
			replaced := *stored
			if err := tc.decode(typeOnly, &replaced); err != nil || replaced.Text() != "X:public:" || replaced.Key() != nil {
				t.Errorf("a type alone decodes into a stored key as %v and gives %q, want nil and \"X:public:\"", err, replaced.Text())
			}
			if stored.Text() != want {
				t.Errorf("decoding into a copy changes the stored key to %q, want %q", stored.Text(), want)
			}

			var embedding struct {
				*StoredKey

				Name string
			}
			if err := tc.decode(data, &embedding); !errors.Is(err, ErrInvalidFormat) {
				t.Errorf("decoding into a struct that embeds a nil *StoredKey = %v, want ErrInvalidFormat", err)
			}

			burned := NewStoredKey("Ed25519", true, []byte{1, 2, 3})
			burned.Burn()
			if data, err := tc.encode(holder{Value: *burned}); !errors.Is(err, ErrBurned) {
				t.Errorf("a burned stored key encodes as %x, %v; want ErrBurned", data, err)
			}
		})
	}
}

// TestStoredKey_ConcurrentBurn runs Burn alongside every method that reads
// the key, so that the race detector reports a Burn that clears a key while
// it is encoded or loaded.
func TestStoredKey_ConcurrentBurn(t *testing.T) {
	t.Parallel()

	stored, err := mustNewKeyPair(t, KeyPairTypeEd25519).Export()
	if err != nil {
		t.Fatal(err)
	}
	copied := *stored
	var wg sync.WaitGroup
	for _, use := range []func(){
		func() { _ = stored.Text() },
		func() { _ = copied.Key() },
		func() { _, _ = stored.Bytes() },
		func() { _, _ = copied.JSON() },
		func() { _, _ = LoadKeyPair(stored) },
		func() { _ = fmt.Sprint(stored) },
		stored.Burn,
		copied.Burn,
	} {
		wg.Go(func() {
			for range 100 {
				use()
			}
		})
	}
	wg.Wait()
	if _, err := LoadKeyPair(&copied); !errors.Is(err, ErrBurned) {
		t.Fatalf("LoadKeyPair after Burn = %v, want ErrBurned", err)
	}
}

func TestLoadKey_RejectsInvalidData(t *testing.T) {
	t.Parallel()

	emptyKey, err := cbor.Marshal(NewStoredKey(string(KeyPairTypeEd25519), false, nil))
	if err != nil {
		t.Fatal(err)
	}
	valid, err := (NewStoredKey(string(KeyPairTypeEd25519), false, []byte{1})).Bytes()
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
