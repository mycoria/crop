package crop

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// TestStoredKey_TypeNameOtherLetters checks that a type name matches in
// either case of the letters A to Z and with no other letter in the place of
// one: Unicode folds the long s (U+017F) to s and the Kelvin sign (U+212A) to
// k, with which a stored key would load as a key of a type under a name that
// a program comparing bytes does not find the type in.
func TestStoredKey_TypeNameOtherLetters(t *testing.T) {
	t.Parallel()

	folding := strings.NewReplacer("S", "\u017f", "s", "\u017f", "K", "\u212a", "k", "\u212a")
	for _, kpt := range AllKeyPairTypes() {
		exported, err := mustNewKeyPair(t, kpt).ToPublic().Export()
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{strings.ToLower(string(kpt)), strings.ToUpper(string(kpt))} {
			if kp, err := LoadKeyPair(NewStoredKey(name, false, exported.Key())); err != nil || kp.Type() != kpt {
				t.Errorf("%q: LoadKeyPair = %v, want a key pair of type %s", name, err, kpt)
			}
		}
		other := folding.Replace(string(kpt))
		if other == string(kpt) {
			continue // A name without s or k.
		}
		stored := NewStoredKey(other, false, exported.Key())
		if stored.IsType(string(kpt)) {
			t.Errorf("%q is taken for the type %s", other, kpt)
		}
		if found, ok := FindStoredKeyType(stored, AllKeyPairTypes()); ok {
			t.Errorf("%q is found as the type %s", other, found)
		}
		if kp, err := LoadKeyPair(stored); !errors.Is(err, ErrInvalidKeyPairType) || kp != nil {
			t.Errorf("%q: LoadKeyPair = %v, %v; want nil, ErrInvalidKeyPairType", other, kp, err)
		}
	}

	for _, names := range [][2]string{{"key", "\u212aey"}, {"sign", "\u017fign"}, {"\u00e9", "\u00c9"}, {"ab", "a"}, {"a", "ab"}} {
		if NewStoredKey(names[1], false, nil).IsType(names[0]) {
			t.Errorf("%q is taken for the type %q", names[1], names[0])
		}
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

// TestStoredKey_DecodeKeepsPreviousKey checks that decoding into a stored key
// leaves the key that it replaces as it is, in memory and for a copy made
// before, and that Burn of that copy clears it and leaves the decoded key: a
// program that decodes private keys into one stored key clears the earlier
// ones only this way.
func TestStoredKey_DecodeKeepsPreviousKey(t *testing.T) {
	t.Parallel()

	previous, next := []byte("the previous key"), []byte("the next key")
	for name, tc := range map[string]struct {
		encode func(*StoredKey) ([]byte, error)
		decode func(*StoredKey, []byte) error
	}{
		"cbor": {(*StoredKey).Bytes, (*StoredKey).UnmarshalCBOR},
		"json": {(*StoredKey).JSON, (*StoredKey).UnmarshalJSON},
	} {
		data, err := tc.encode(NewStoredKey("Ed25519", true, next))
		if err != nil {
			t.Fatal(err)
		}
		stored := NewStoredKey("Ed25519", true, previous)
		held, before := *stored.secret.key, *stored
		if err := tc.decode(stored, data); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(held, previous) || !bytes.Equal(before.Key(), previous) {
			t.Errorf("%s: decoding cleared the previous key, which a copy still holds", name)
		}
		before.Burn()
		if !allZero(held) || !bytes.Equal(stored.Key(), next) {
			t.Errorf("%s: after Burn of the copy, previous key cleared: %t, decoded key %q", name, allZero(held), stored.Key())
		}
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

// storedKeyLoader is one way to load the CBOR or JSON format of a stored key.
type storedKeyLoader struct {
	json    bool
	marshal func(*StoredKey) ([]byte, error)
	// load returns the stored key that it loaded or decoded into. Where
	// keeps is set, it decodes into storedKeyKept, which must stay as it
	// was if load fails.
	load  func([]byte) (*StoredKey, error)
	keeps bool
}

// storedKeyKept returns the stored key that a storedKeyLoader with keeps
// decodes into.
func storedKeyKept() *StoredKey {
	return NewStoredKey("X", false, []byte{9})
}

// storedKeyLoaders returns every way to load the CBOR or JSON format of a
// stored key.
func storedKeyLoaders() map[string]storedKeyLoader {
	into := func(decode func(*StoredKey, []byte) error) func([]byte) (*StoredKey, error) {
		return func(data []byte) (*StoredKey, error) {
			sk := storedKeyKept()
			return sk, decode(sk, data)
		}
	}
	return map[string]storedKeyLoader{
		"LoadKeyFromBytes": {false, (*StoredKey).Bytes, LoadKeyFromBytes, false},
		"LoadKeyFromJSON":  {true, (*StoredKey).JSON, LoadKeyFromJSON, false},
		"UnmarshalCBOR":    {false, (*StoredKey).Bytes, into((*StoredKey).UnmarshalCBOR), true},
		"UnmarshalJSON":    {true, (*StoredKey).JSON, into((*StoredKey).UnmarshalJSON), true},
		"cbor.Unmarshal":   {false, (*StoredKey).Bytes, into(func(sk *StoredKey, data []byte) error { return cbor.Unmarshal(data, sk) }), true},
		"json.Unmarshal":   {true, (*StoredKey).JSON, into(func(sk *StoredKey, data []byte) error { return json.Unmarshal(data, sk) }), true},
	}
}

// checkKept fails the test if a loader that failed returned a stored key, or
// changed the stored key that it decodes into.
func (l storedKeyLoader) checkKept(t *testing.T, sk *StoredKey) {
	t.Helper()
	switch {
	case !l.keeps && sk != nil:
		t.Errorf("got a stored key of type %.8q", sk.Type)
	case l.keeps && sk.Text() != storedKeyKept().Text():
		t.Errorf("the stored key is %.16q, want %q as before", sk.Text(), storedKeyKept().Text())
	}
}

// TestStoredKey_EncodingSize checks that every way to load the CBOR or JSON
// format of a stored key accepts maxKeyEncodingSize bytes and refuses one byte
// more, although it is a valid encoding of a key that the loader accepts, and
// that a stored key that is decoded into keeps its key then: a loader without
// a bound lets a peer that sends a key use up time and memory.
func TestStoredKey_EncodingSize(t *testing.T) {
	t.Parallel()

	// encoded returns a stored key of type "AAAA…" in exactly size bytes of a
	// format, which no regular encoding of a key within maxKeyTypeSize and
	// maxKeySize reaches. JSON takes white space. CBOR takes its key as an
	// array of integers, of two bytes each, and a type name that fills the
	// rest up: one of 24 to 255 bytes has a header of two bytes.
	const cborKeySize = 8100
	encoded := func(t *testing.T, json bool, size int) []byte {
		t.Helper()
		if json {
			const start, end = `{"t":"AAAA","k":"AQ=="`, `}`
			return []byte(start + strings.Repeat(" ", size-len(start)-len(end)) + end)
		}
		data := []byte{0xA2, 0x61, 'k', 0x99, cborKeySize >> 8, cborKeySize & 0xFF}
		data = append(data, bytes.Repeat([]byte{0x18, 0xFF}, cborKeySize)...)
		name, err := cbor.Marshal(strings.Repeat("A", size-len(data)-4))
		if err != nil {
			t.Fatal(err)
		}
		data = append(append(data, 0x61, 't'), name...)
		if len(data) != size {
			t.Fatalf("encoding of %d bytes: got %d bytes", size, len(data))
		}
		return data
	}

	for name, l := range storedKeyLoaders() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			wantKey := []byte{1}
			if !l.json {
				wantKey = bytes.Repeat([]byte{0xFF}, cborKeySize)
			}
			sk, err := l.load(encoded(t, l.json, maxKeyEncodingSize))
			if err != nil || !strings.HasPrefix(sk.Type, "AAAA") || !bytes.Equal(sk.Key(), wantKey) {
				t.Fatalf("at the bound: got %v, want the stored key", err)
			}

			sk, err = l.load(encoded(t, l.json, maxKeyEncodingSize+1))
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("one byte above the bound: got %v, want ErrInvalidFormat", err)
			}
			l.checkKept(t, sk)
		})
	}
}

// TestStoredKey_NoCBORData checks that LoadKeyFromBytes and UnmarshalCBOR
// refuse no input with ErrInvalidFormat, and not with the io.EOF that CBOR's
// decoder returns for it: a program that loads keys one after another would
// take io.EOF for the end of its input, not for a key that failed to load. A
// stored key that is decoded into stays as it was.
func TestStoredKey_NoCBORData(t *testing.T) {
	t.Parallel()

	loaders := storedKeyLoaders()
	for _, name := range []string{"LoadKeyFromBytes", "UnmarshalCBOR"} {
		for _, data := range [][]byte{nil, {}} {
			l := loaders[name]
			sk, err := l.load(data)
			if !errors.Is(err, ErrInvalidFormat) || errors.Is(err, io.EOF) {
				t.Fatalf("%s(%#v) = %v; want ErrInvalidFormat and not io.EOF", name, data, err)
			}
			l.checkKept(t, sk)
		}
	}
}

// TestStoredKey_MalformedCBOR checks that LoadKeyFromBytes and UnmarshalCBOR
// refuse input that is not one well-formed CBOR data item within the
// decoder's limits with an error of crop's own, which holds nothing of the
// input. The decoder's error prints the bytes of a length that does not fit
// an int as a number, which can be bytes of a key, in an error that programs
// log. A stored key that is decoded into stays as it was.
func TestStoredKey_MalformedCBOR(t *testing.T) {
	t.Parallel()

	valid, err := NewStoredKey("A", true, []byte{1, 2, 3}).Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	// 0x5B, 0x7B, 0x9B and 0xBB start a byte string, a text, an array and a
	// map with a length of eight bytes. Where an int has 32 bits, the decoder
	// reads only the low four of them. In this length, the top bit is set in
	// the first byte and in the fifth, so that it is negative as an int of
	// either size, which the decoder refuses as too large and prints. 0x5A
	// starts a byte string with a length of four bytes that fits no int of
	// 32 bits; where an int has 64 bits, the decoder refuses it as input
	// that ends early. 0x9A starts an array with a length of four bytes.
	length := []byte{0xFF, 1, 2, 3, 0x84, 5, 6, 7}
	inputs := map[string][]byte{
		"byte string length beyond an int": append([]byte{0x5B}, length...),
		"text length beyond an int":        append([]byte{0x7B}, length...),
		"array length beyond an int":       append([]byte{0x9B}, length...),
		"map length beyond an int":         append([]byte{0xBB}, length...),
		"length beyond an int of 32 bits":  {0x5A, 0xFF, 1, 2, 3},
		"simple value that takes one byte": {0xF8, 0x17},
		"reserved bits in the first byte":  {0x1C},
		"break without an indefinite item": {0xFF},
		"input that ends early":            valid[:len(valid)-1],
		"data after the key":               append(bytes.Clone(valid), 0xF6),
		"nesting beyond the decoder's":     append(bytes.Repeat([]byte{0x81}, 64), 0x00),
		"more elements than the decoder's": {0x9A, 0x7F, 0xFF, 0xFF, 0xFF},
		"a key inside a length":            append([]byte{0xA1, 0x61, 'k', 0x5B}, bytes.Repeat([]byte{0xA5}, 32)...),
	}

	loaders := storedKeyLoaders()
	for _, name := range []string{"LoadKeyFromBytes", "UnmarshalCBOR"} {
		for inputName, data := range inputs {
			t.Run(name+"/"+inputName, func(t *testing.T) {
				t.Parallel()

				l := loaders[name]
				sk, err := l.load(data)
				if !errors.Is(err, errMalformedCBOR) || !errors.Is(err, ErrInvalidFormat) {
					t.Fatalf("got %v; want errMalformedCBOR", err)
				}
				if err.Error() != errMalformedCBOR.Error() {
					t.Fatalf("the error says %q, which is more than %q", err, errMalformedCBOR)
				}
				l.checkKept(t, sk)
			})
		}
	}
}

// TestStoredKey_RefusedKeyCleared checks that the key of a decoded encoding
// is cleared when the encoding becomes no stored key, as for a stored key
// without a type or beyond the bounds of the loaders, so that a private key
// does not stay in memory because its stored key was refused. It checks
// loadStoredKeyEncoding, which the loaders call, checkDecodedSize, which the
// unmarshalers call for the bounds, and drop, which all call after a failed
// decode. A stored key that loads takes the key as it is.
func TestStoredKey_RefusedKeyCleared(t *testing.T) {
	t.Parallel()

	newKey := func(size int) []byte { return bytes.Repeat([]byte{0xA5}, size) }

	for name, encoded := range map[string]*storedKeyEncoding{
		"no type":            {Key: newKey(32)},
		"type name too long": {Type: strings.Repeat("A", maxKeyTypeSize+1), Key: newKey(32)},
		"key too long":       {Type: "A", IsPrivate: true, Key: newKey(maxKeySize + 1)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key := encoded.Key
			if sk, err := loadStoredKeyEncoding(encoded); !errors.Is(err, ErrInvalidFormat) || sk != nil {
				t.Fatalf("got %v, %v; want nil, ErrInvalidFormat", sk, err)
			}
			if !allZero(key) {
				t.Fatal("the refused key is not cleared")
			}
		})
	}

	t.Run("checkDecodedSize", func(t *testing.T) {
		t.Parallel()

		for name, encoded := range map[string]*storedKeyEncoding{
			"type name too long": {Type: strings.Repeat("A", maxKeyTypeSize+1), Key: newKey(32)},
			"key too long":       {Type: "A", Key: newKey(maxKeySize + 1)},
		} {
			key := encoded.Key
			if err := encoded.checkDecodedSize(); !errors.Is(err, ErrInvalidFormat) || !allZero(key) {
				t.Errorf("%s: got %v, cleared %v; want ErrInvalidFormat and a cleared key", name, err, allZero(key))
			}
		}
		atBounds := &storedKeyEncoding{Type: strings.Repeat("A", maxKeyTypeSize), Key: newKey(maxKeySize)}
		if err := atBounds.checkDecodedSize(); err != nil || !bytes.Equal(atBounds.Key, newKey(maxKeySize)) {
			t.Errorf("at the bounds: got %v, want the encoding as it was", err)
		}
	})

	t.Run("accepted", func(t *testing.T) {
		t.Parallel()

		encoded := &storedKeyEncoding{Type: "A", IsPrivate: true, Key: newKey(32)}
		sk, err := loadStoredKeyEncoding(encoded)
		if err != nil || !bytes.Equal(sk.Key(), newKey(32)) {
			t.Fatalf("got %v, %v; want the stored key with its key", sk, err)
		}
	})

	t.Run("drop", func(t *testing.T) {
		t.Parallel()

		encoded := &storedKeyEncoding{Type: "A", Key: newKey(32)}
		key := encoded.Key
		encoded.drop()
		if !allZero(key) {
			t.Fatal("drop does not clear the key")
		}
		(*storedKeyEncoding)(nil).drop() // What a decoder leaves if it fails before it decodes.
	})
}

// TestStoredKey_FieldSizes checks that every way to load the CBOR or JSON
// format of a stored key accepts a type name of maxKeyTypeSize bytes with a
// key of maxKeySize bytes, also a name that JSON writes in six bytes for each
// of its own, and refuses one byte more of either: the two bounds keep the
// encoding of every stored key that a loader accepted within what the loader
// accepts, so that a stored key that loaded once loads again. The encoders
// refuse one byte more of either too, with ErrInvalidFormat, and a type name
// that is not UTF-8, which the formats do not hold as it is: a program that
// stored such a key and kept no other copy could not load it again. A stored
// key that is refused keeps its key.
func TestStoredKey_FieldSizes(t *testing.T) {
	t.Parallel()

	for name, l := range storedKeyLoaders() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			newKey := func(typeSize, keySize int) *StoredKey {
				return NewStoredKey(strings.Repeat("<", typeSize), true, bytes.Repeat([]byte{0xFF}, keySize))
			}
			// encoded returns the encoding as a stored key writes it, also
			// for the sizes that a stored key refuses to encode.
			encoded := func(typeSize, keySize int) []byte {
				sk := newKey(typeSize, keySize)
				encoding := &storedKeyEncoding{Type: sk.Type, IsPrivate: sk.IsPrivate, Key: sk.Key()}
				marshal := cbor.Marshal
				if l.json {
					marshal = json.Marshal
				}
				data, err := marshal(encoding)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}

			sk, err := l.load(encoded(maxKeyTypeSize, maxKeySize))
			if err != nil || len(sk.Type) != maxKeyTypeSize || !sk.IsPrivate || len(sk.Key()) != maxKeySize {
				t.Fatalf("at the bounds: got %v, want the stored key", err)
			}
			// What the loader accepted, the stored key encodes to the same
			// bytes again.
			if again, err := l.marshal(sk); err != nil || !bytes.Equal(again, encoded(maxKeyTypeSize, maxKeySize)) {
				t.Fatalf("at the bounds: the stored key does not encode as before: %v", err)
			}

			for name, sizes := range map[string][2]int{
				"type name": {maxKeyTypeSize + 1, maxKeySize},
				"key":       {maxKeyTypeSize, maxKeySize + 1},
			} {
				sk, err := l.load(encoded(sizes[0], sizes[1]))
				if !errors.Is(err, ErrInvalidFormat) {
					t.Fatalf("%s one byte above its bound: got %v, want ErrInvalidFormat", name, err)
				}
				l.checkKept(t, sk)

				refused := newKey(sizes[0], sizes[1])
				if data, err := l.marshal(refused); !errors.Is(err, ErrInvalidFormat) || data != nil {
					t.Fatalf("encoding a %s one byte above its bound: got %d bytes, %v; want none, ErrInvalidFormat", name, len(data), err)
				}
				if !bytes.Equal(refused.Key(), bytes.Repeat([]byte{0xFF}, sizes[1])) {
					t.Fatalf("encoding a %s one byte above its bound changed the key of the stored key", name)
				}
			}

			notUTF8 := NewStoredKey("A\xffB", true, []byte{1})
			if data, err := l.marshal(notUTF8); !errors.Is(err, ErrInvalidFormat) || data != nil {
				t.Fatalf("encoding a type name that is not UTF-8: got %q, %v; want none, ErrInvalidFormat", data, err)
			}
			if notUTF8.Text() != "A\xffB:private:2" {
				t.Fatalf("the text format of a type name that is not UTF-8: got %q", notUTF8.Text())
			}
		})
	}
}

// TestStoredKey_ErrorsQuoteNoValue checks that no way to load the CBOR or JSON
// format of a stored key returns an error that quotes a value of the input.
// The decoders print a number that does not fit its field: a byte of the key
// where a program wrote the key as an array of numbers, in an error that
// programs log, and a bignum in more digits than the input has bytes. The
// error still names what kind of value fits no field.
func TestStoredKey_ErrorsQuoteNoValue(t *testing.T) {
	t.Parallel()

	// Each input holds a number that fits no field, whose digits are the
	// marker that the error must not hold. 0x61 starts a text of one byte.
	cborKey := func(key ...byte) []byte {
		return append([]byte{0xA2, 0x61, 't', 0x61, 'A', 0x61, 'k'}, key...)
	}
	type input struct {
		data   []byte
		marker string
	}
	inputs := map[bool]map[string]input{
		true: {
			"negative":  {[]byte(`{"t":"A","p":true,"k":[12,-91,7]}`), "91"},
			"fraction":  {[]byte(`{"t":"A","p":true,"k":[12,37.75]}`), "37"},
			"too large": {[]byte(`{"t":"A","p":true,"k":[12,4711]}`), "4711"},
			"long":      {[]byte(`{"t":"A","p":true,"k":[12,` + strings.Repeat("5", 600) + `]}`), "555"},
		},
		false: {
			"too large":       {cborKey(0x82, 0x0C, 0x19, 0x12, 0x67), "4711"},
			"64 bits":         {cborKey(0x81, 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF), "18446744073709551615"},
			"bignum":          {cborKey(0x81, 0xC2, 0x49, 1, 2, 3, 4, 5, 6, 7, 8, 9), "18591708106338011145"},
			"negative bignum": {cborKey(0x81, 0xC3, 0x49, 1, 2, 3, 4, 5, 6, 7, 8, 9), "18591708106338011146"},
		},
	}

	for name, l := range storedKeyLoaders() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for name, in := range inputs[l.json] {
				sk, err := l.load(in.data)
				if err == nil {
					t.Fatalf("%s: got no error", name)
				}
				l.checkKept(t, sk)
				if strings.Contains(err.Error(), in.marker) {
					t.Errorf("%s: the error quotes the value: %.120q", name, err)
				}
				if !strings.Contains(err.Error(), "cannot unmarshal") {
					t.Errorf("%s: the error does not say what fits no field: %.120q", name, err)
				}
			}
		})
	}
}

// TestStoredKey_TypeNameNotUTF8 checks that no way to load the CBOR or JSON
// format of a stored key returns a type name that is not UTF-8, which the
// encoders of both formats refuse to write: a program could then not store
// again the key that it loaded. CBOR refuses such a name, as a text and as a
// byte string, and JSON reads U+FFFD for each invalid byte.
func TestStoredKey_TypeNameNotUTF8(t *testing.T) {
	t.Parallel()

	// The type "A\xff" and the key 01. 0x62 starts a text of two bytes, 0x42
	// a byte string of two.
	refused := map[string][]byte{
		"text":        {0xA2, 0x61, 't', 0x62, 'A', 0xFF, 0x61, 'k', 0x41, 1},
		"byte string": {0xA2, 0x61, 't', 0x42, 'A', 0xFF, 0x61, 'k', 0x41, 1},
	}
	replaced := []byte("{\"t\":\"A\xff\",\"k\":\"AQ==\"}")

	for name, l := range storedKeyLoaders() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if l.json {
				sk, err := l.load(replaced)
				if err != nil || sk.Type != "A\uFFFD" {
					t.Fatalf("got %v and the type %+q, want the type \"A\\ufffd\"", err, sk.Type)
				}
				if _, err := l.marshal(sk); err != nil {
					t.Fatalf("the loaded key does not encode: %v", err)
				}
				return
			}
			for name, data := range refused {
				sk, err := l.load(data)
				if err == nil {
					t.Fatalf("a type name as a %s that is not UTF-8: got no error", name)
				}
				l.checkKept(t, sk)
			}
		})
	}
}

// TestStoredKey_StrictFields checks that every way to load the CBOR or JSON
// format of a stored key refuses a repeated field, an unknown field and a
// field name in another case, and leaves a stored key that is decoded into as
// it was. CBOR's default mode takes the first of a repeated field and
// encoding/json the last, and encoding/json matches names without regard to
// case: two programs could read different keys from the same data.
func TestStoredKey_StrictFields(t *testing.T) {
	t.Parallel()

	// A CBOR map of the type "A" and the key 01, which the cases extend.
	// 0x61 starts a text of one byte, 0x41 a byte string of one.
	cborKey := []byte{0x61, 't', 0x61, 'A', 0x61, 'k', 0x41, 1}
	cborMap := func(header byte, more ...byte) []byte {
		return append(append([]byte{header}, cborKey...), more...)
	}

	refused := map[bool]map[string][]byte{
		true: {
			"repeated key":          []byte(`{"t":"A","k":"AQ==","k":"Ag=="}`),
			"repeated type":         []byte(`{"t":"A","t":"B","k":"AQ=="}`),
			"repeated private":      []byte(`{"t":"A","p":true,"p":false,"k":"AQ=="}`),
			"repeated after null":   []byte(`{"t":"A","k":null,"k":"AQ=="}`),
			"repeated as an escape": []byte(`{"t":"A","k":"AQ==","\u006b":"Ag=="}`),
			"upper case":            []byte(`{"t":"A","K":"AQ=="}`),
			"both cases":            []byte(`{"t":"A","k":"AQ==","K":"Ag=="}`),
			"Kelvin sign":           []byte(`{"t":"A","\u212a":"AQ=="}`),
			"unknown":               []byte(`{"t":"A","k":"AQ==","x":1}`),
			"unknown without name":  []byte(`{"t":"A","k":"AQ==","":1}`),
			"array":                 []byte(`["A","AQ=="]`),
			"string":                []byte(`"A"`),
			"number":                []byte(`1`),
			"true":                  []byte(`true`),
			"second value":          []byte(`{"t":"A","k":"AQ=="}{}`),
			"unfinished":            []byte(`{"t":"A","k":"AQ=="`),
			"unfinished member":     []byte(`{"t":"A","k":`),
			"empty":                 {},
		},
		false: {
			"repeated key":           cborMap(0xA3, 0x61, 'k', 0x41, 2),
			"repeated type":          cborMap(0xA3, 0x61, 't', 0x61, 'B'),
			"repeated private":       cborMap(0xA4, 0x61, 'p', 0xF5, 0x61, 'p', 0xF4),
			"repeated, of any size":  cborMap(0xBF, 0x61, 'k', 0x41, 2, 0xFF),
			"upper case":             {0xA2, 0x61, 't', 0x61, 'A', 0x61, 'K', 0x41, 1},
			"both cases":             cborMap(0xA3, 0x61, 'K', 0x41, 2),
			"unknown":                cborMap(0xA3, 0x61, 'x', 1),
			"unknown with a number":  cborMap(0xA3, 1, 1),
			"unknown without a name": cborMap(0xA3, 0x60, 1),
		},
	}
	// Other encodings of the fields still load.
	accepted := map[bool][]byte{
		true:  []byte(` { "k" : "AQ==" , "p" : null , "\u0074" : "A" } `),
		false: {0xBF, 0x61, 'k', 0x41, 1, 0x61, 'p', 0xF6, 0x61, 't', 0x61, 'A', 0xFF},
	}

	for name, l := range storedKeyLoaders() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sk, err := l.load(accepted[l.json])
			if err != nil || sk.Text() != "A:public:2" {
				t.Fatalf("other encoding: got %v, want the stored key", err)
			}
			for name, data := range refused[l.json] {
				sk, err := l.load(data)
				// The unmarshalers return the errors of their decoders.
				if err == nil || !l.keeps && !errors.Is(err, ErrInvalidFormat) {
					t.Fatalf("%s: got %v, want an error, of the loaders ErrInvalidFormat", name, err)
				}
				// JSON that ends early is no regular end of a stream.
				if l.json && errors.Is(err, io.EOF) {
					t.Fatalf("%s: got %v, want no io.EOF", name, err)
				}
				l.checkKept(t, sk)
			}
		})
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
		"json null":           func() (*StoredKey, error) { return LoadKeyFromJSON([]byte("null")) },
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
