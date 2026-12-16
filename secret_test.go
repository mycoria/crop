package crop

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestNewSecret(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ length, want int }{
		{-1, minSecretLength},
		{0, minSecretLength},
		{minSecretLength - 1, minSecretLength},
		{minSecretLength, minSecretLength},
		{100, 100},
	} {
		if got := len(NewSecret(tc.length)); got != tc.want {
			t.Fatalf("len(NewSecret(%d)) = %d, want %d", tc.length, got, tc.want)
		}
	}

	if a, b := NewSecret(0), NewSecret(0); bytes.Equal(a, b) || allZero(a) {
		t.Fatalf("NewSecret returned repeated or zero secrets: %x, %x", a, b)
	}
}

func TestAllZero(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		b    []byte
		want bool
	}{
		{name: "nil", b: nil, want: true},
		{name: "zeros", b: make([]byte, 32), want: true},
		{name: "first byte set", b: append([]byte{1}, make([]byte, 31)...), want: false},
		{name: "last byte set", b: append(make([]byte, 31), 0x80), want: false},
	} {
		if got := allZero(tc.b); got != tc.want {
			t.Fatalf("%s: allZero = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// secretHolder is an object that holds secrets, with what its Format writes
// between the parentheses after its type, and the secrets it holds.
type secretHolder struct {
	value   any
	details string
	secrets [][]byte
}

// secretHolders returns an object of every type that holds secrets, for every
// algorithm in the test lists, so that a new algorithm is tested too: key
// pairs, also configured ones, and their stored keys; key exchanges in both
// roles, and the key makers they make; key makers; MAC handlers; challenges;
// value hashers; session ciphers; storage ciphers with their writers, readers
// and ReaderAts, and the writers and readers of compressed streams; and zero
// values. A new type of an existing family fails the helpers that pick its
// secrets until they know it; a new family needs cases here, which
// TestTypesFormat calls for.
func secretHolders(t *testing.T) map[string]secretHolder {
	t.Helper()

	holders := make(map[string]secretHolder)
	// add clones the secrets, as the tests burn the objects that hold them,
	// and drops nil ones, of objects that hold none.
	add := func(name string, value any, details string, secrets ...[]byte) {
		if _, ok := holders[name]; ok {
			t.Fatalf("two objects named %q", name)
		}
		h := secretHolder{value: value, details: details}
		for _, secret := range secrets {
			switch {
			case secret == nil:
				continue
			case len(secret) < 12:
				t.Fatalf("%s: a secret of %d bytes is too short to find in the output", name, len(secret))
			}
			h.secrets = append(h.secrets, bytes.Clone(secret))
		}
		holders[name] = h
	}

	// Zero values hold no secret, but must print alike.
	add("zero CompositeKeyPair", &CompositeKeyPair{}, "")
	add("zero HybridKEMKeyExchange", &HybridKEMKeyExchange{}, "")
	add("zero StoredKey", StoredKey{}, `"", public`)
	add("zero ValueHasher", ValueHasher{}, "<nil>")

	for _, kpt := range AllKeyPairTypes() {
		// keyPair returns a new key pair, its export and its secret. The
		// configured key pair gets one of its own: it shares the keys of the
		// key pair it configures, and each subtest burns its object, which
		// would leave the other subtest scanning wiped keys.
		keyPair := func() (KeyPair, *StoredKey, []byte) {
			kp := mustNewKeyPair(t, kpt)
			stored, err := kp.Export()
			if err != nil {
				t.Fatalf("%s: Export: %v", kpt, err)
			}
			// An Ed25519 private key ends with its public key.
			secret := stored.Key
			if kpt == KeyPairTypeEd25519 {
				secret = secret[:ed25519.SeedSize]
			}
			return kp, stored, secret
		}
		kp, stored, secret := keyPair()
		add("key pair "+string(kpt), kp, string(kpt), secret)
		add("stored key "+string(kpt), stored, strconv.QuoteToASCII(stored.Type)+", private", secret)
		base, _, baseSecret := keyPair()
		add("key pair "+string(kpt)+" configured", mustWithOptions(t, base, SignatureOptions{Context: []byte("format")}), string(kpt), baseSecret)
	}

	for _, kxt := range allKeyExchangeTypes {
		initiator := newKeyExchange(t, kxt, false)
		responder := newKeyExchange(t, kxt, true)
		add("key exchange "+string(kxt)+" initiator", initiator, string(kxt), exchangePrivateKey(t, initiator))
		add("key exchange "+string(kxt)+" responder", responder, string(kxt), exchangePrivateKey(t, responder))
		km := mustMakeKeys(t, newKeyExchange(t, kxt, true), mustExchangeMsg(t, initiator))
		add("key exchange "+string(kxt)+" key maker", km, string(km.Type()), keyMakerMaterial(t, km))
	}

	for _, km := range allKeyMakers {
		material := NewSecret(32)
		maker, err := NewKeyMaker(km.kmt, bytes.Clone(material))
		if err != nil {
			t.Fatalf("%s: NewKeyMaker: %v", km.kmt, err)
		}
		add("key maker "+string(km.kmt), maker, string(km.kmt), material)
	}

	for _, act := range allAuthCodeTypes {
		signKey, verifyKey := NewSecret(macDerivedKeySize), NewSecret(macDerivedKeySize)
		handler, err := NewAuthCodeHandler(act, signKey, verifyKey, NewStrictSequenceChecker())
		if err != nil {
			t.Fatalf("%s: NewAuthCodeHandler: %v", act, err)
		}
		// An HMAC holds its keys XORed with the inner and outer pads.
		add("MAC "+string(act), handler, string(act), signKey, verifyKey,
			xorBytes(signKey, 0x36), xorBytes(signKey, 0x5c), xorBytes(verifyKey, 0x36), xorBytes(verifyKey, 0x5c))
	}

	for _, ch := range allChallengeTypes {
		// The purpose or a context holds the secret that the peers share.
		purpose, requester, responder := NewSecret(32), NewSecret(32), NewSecret(32)
		challenge, err := NewChallenge(ch.ct, string(purpose), string(requester), string(responder))
		if err != nil {
			t.Fatalf("%s: NewChallenge: %v", ch.ct, err)
		}
		add("challenge "+string(ch.ct), challenge, string(ch.ct), purpose, requester, responder)
	}

	// A value hasher holds the state of its hash: HMAC's holds the key XORed
	// with a constant, and SHA-512's the data it has not hashed yet.
	hmacKey, data := NewSecret(32), NewSecret(32)
	keyed := hmac.New(sha512.New, hmacKey)
	add("value hasher HMAC-SHA512", NewValueHasher(keyed), fmt.Sprintf("%T", keyed), xorBytes(hmacKey, 0x36))
	plain := sha512.New()
	vh := NewValueHasher(plain)
	vh.Add(data)
	add("value hasher SHA-512", vh, fmt.Sprintf("%T", plain), data)

	for _, ct := range allCipherTypes {
		material := NewSecret(32)
		a, b := newSessionPairFrom(t, ct, false, material)
		// Send a message, so that the ciphers hold its nonce. A nonce that
		// is not in the message is the nonce IV of its key XORed with the
		// sequence number, which is; one in the message is public.
		message, _, err := a.Seal(nil, []byte("format"), nil)
		if err == nil {
			_, _, err = b.Open(nil, message, nil)
		}
		if err != nil {
			t.Fatalf("%s: send a message: %v", ct, err)
		}
		for party, s := range map[string]SessionCipher{"a": a, "b": b} {
			impl := s.(*sessionCipher)
			secrets := [][]byte{material, impl.secrets.sealChain, impl.secrets.openChain}
			for _, nonce := range [][]byte{impl.secrets.sealNonce[:], impl.secrets.openNonce[:]} {
				// A cipher that has not sealed or opened holds a zero nonce.
				if !ct.nonceInMessage() && !allZero(nonce) {
					secrets = append(secrets, nonce)
				}
			}
			add("session "+string(ct)+" "+party, s, string(ct), secrets...)
		}

		addStorageHolders(t, add, ct)
	}
	return holders
}

// addStorageHolders adds a storage cipher of the type to the holders, with a
// writer, a reader and a ReaderAt of its streams, and a writer and a reader of
// a stream compressed with each type. A ReaderAt of a compressed stream holds
// no plaintext either: it adds only offsets, behind a pointer.
func addStorageHolders(t *testing.T, add func(name string, value any, details string, secrets ...[]byte), ct CipherType) {
	t.Helper()

	sc := newStorageCipher(t, ct)
	streamKeys := keyMakerMaterial(t, sc.(*storageCipher).streamKeys)
	add("storage "+string(ct), sc, string(ct), streamKeys)

	// The writer holds what was written until its chunk is full, and the
	// reader the rest of the chunk that it read from.
	plaintext := NewSecret(1000)
	w, err := sc.NewWriter(io.Discard, nil, nil)
	if err == nil {
		_, err = w.Write(plaintext)
	}
	if err != nil {
		t.Fatalf("%s: write: %v", ct, err)
	}
	add("storage "+string(ct)+" writer", w, string(ct), plaintext, streamKeys)
	sealed, err := sc.Seal(plaintext, nil, nil)
	if err != nil {
		t.Fatalf("%s: Seal: %v", ct, err)
	}
	r, err := sc.NewReader(bytes.NewReader(sealed), nil)
	if err == nil {
		_, err = r.Read(make([]byte, 10))
	}
	if err != nil {
		t.Fatalf("%s: read: %v", ct, err)
	}
	add("storage "+string(ct)+" reader", r, string(ct), plaintext[10:], streamKeys)
	ra, err := sc.NewReaderAt(bytes.NewReader(sealed), int64(len(sealed)), nil)
	if err != nil {
		t.Fatalf("%s: NewReaderAt: %v", ct, err)
	}
	add("storage "+string(ct)+" reader at", ra, string(ct), streamKeys)

	// A compressed stream's writer holds what was written in its
	// compressor. Its reader holds the parts of the chunk it read from,
	// which are compressed, the data of the part it opened, and in the
	// decompressor, that part compressed. The data repeats a random block,
	// so that it compresses, but shares no run of bytes with what Format
	// prints, as text might.
	for _, compression := range streamCompressionTypes {
		name := "storage " + string(ct) + " " + string(compression)
		info := &StorageInfo{Compression: compression}
		w, err := sc.NewWriter(io.Discard, nil, info)
		if err == nil {
			_, err = w.Write(plaintext)
		}
		if err != nil {
			t.Fatalf("%s: write: %v", name, err)
		}
		add(name+" writer", w, string(ct), plaintext, streamKeys)

		data := bytes.Repeat(randomData(name, 200), storagePartSize/200+10)
		sealed, err := sc.Seal(data, nil, info)
		if err != nil {
			t.Fatalf("%s: Seal: %v", name, err)
		}
		r, err := sc.NewReader(bytes.NewReader(sealed), nil)
		if err != nil {
			t.Fatalf("%s: NewReader: %v", name, err)
		}
		parts := r.(*storageReader).secrets.parts
		if len(parts) != 2 || parts[0].stored || parts[1].stored {
			t.Fatalf("%s: the first chunk holds %d parts, want 2 compressed ones", name, len(parts))
		}
		first, second := parts[0].body[:32], parts[1].body[:32]
		if _, err := r.Read(make([]byte, 10)); err != nil {
			t.Fatalf("%s: read: %v", name, err)
		}
		add(name+" reader", r, string(ct), data[10:42], first, second, streamKeys)
	}
}

// exchangePrivateKey returns the private key of a key exchange, or nil for one
// without, such as a KEM responder.
func exchangePrivateKey(t *testing.T, kx KeyExchange) []byte {
	t.Helper()

	switch kx := kx.(type) {
	case *X25519KeyExchange:
		return kx.privKey.Bytes()
	case *HybridKEMKeyExchange:
		if kx.privKey == nil {
			return nil
		}
		key, err := kx.privKey.Bytes()
		if err != nil {
			t.Fatalf("%s: private key: %v", kx.Type(), err)
		}
		return key
	}
	t.Fatalf("unknown key exchange %T", kx)
	return nil
}

// hasLock returns whether go vet's copylocks check reports copies of the
// type, by its rule: whether the type, or the element of an array type, is a
// struct whose pointer is a sync.Locker while the struct itself is not, such
// as sync.Mutex, or holds such a type in a field.
func hasLock(typ reflect.Type) bool {
	for typ.Kind() == reflect.Array {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct {
		return false
	}
	locker := reflect.TypeFor[sync.Locker]()
	if reflect.PointerTo(typ).Implements(locker) && !typ.Implements(locker) {
		return true
	}
	for field := range typ.Fields() {
		if hasLock(field.Type) {
			return true
		}
	}
	return false
}

// keyMakerMaterial returns the key material of a key maker.
func keyMakerMaterial(t *testing.T, km KeyMaker) []byte {
	t.Helper()

	switch km := km.(type) {
	case *BLAKE3KeyMaker:
		return *km.material
	case *HKDFSHA512KeyMaker:
		return *km.material
	}
	t.Fatalf("unknown key maker %T", km)
	return nil
}

// secretForms returns the forms in which a secret could show in printed
// output: each run of 6 of its bytes raw, as hex in lower and upper case, with
// and without spaces, as standard and URL base64, in decimal, as fmt prints a
// byte slice with %v, and as Go syntax, as fmt prints it with %#v. With 6
// bytes, base64 is 8 characters without padding; taking a run at every offset
// covers every alignment of the secret in a longer base64 encoding.
func secretForms(secret []byte) []string {
	const run = 6
	var forms []string
	for i := 0; i+run <= len(secret); i++ {
		b := secret[i : i+run]
		forms = append(forms,
			string(b),
			hex.EncodeToString(b),
			strings.ToUpper(hex.EncodeToString(b)),
			fmt.Sprintf("% x", b),
			base64.RawStdEncoding.EncodeToString(b),
			base64.RawURLEncoding.EncodeToString(b),
			strings.Trim(fmt.Sprintf("%d", b), "[]"),
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", b), "[]byte{"), "}"),
		)
	}
	// Keyed BLAKE3 holds its key as little-endian 32-bit words.
	for i := 0; i+8 <= len(secret); i += 4 {
		w0, w1 := binary.LittleEndian.Uint32(secret[i:]), binary.LittleEndian.Uint32(secret[i+4:])
		forms = append(forms, fmt.Sprintf("%d %d", w0, w1), fmt.Sprintf("%x %x", w0, w1))
	}
	return forms
}

// xorBytes returns a copy of b with each byte XORed with x.
func xorBytes(b []byte, x byte) []byte {
	out := bytes.Clone(b)
	for i := range out {
		out[i] ^= x
	}
	return out
}

// TestFormatHidesSecrets checks that fmt prints every object that holds
// secrets as "crop.<type>(<details>)" with every verb, a copy of an exported
// one without a lock alike, as go vet reports no such copy, and a nil pointer
// to one as "<nil>"; that no secret shows in any of the forms of secretForms,
// also with the object inside other values, an unexported field included,
// where fmt calls no Format method and only the object's layout keeps its
// secrets out; and that Format reads nothing that Burn or Close change, so
// that it prints alike after them and races neither under the race detector.
// The objects come from the test lists, so that a new algorithm whose type
// lacks a Format method, or holds a secret inline, fails here.
func TestFormatHidesSecrets(t *testing.T) {
	t.Parallel()

	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%c", "%U", "% x", "%#x", "%10v"}
	for name, h := range secretHolders(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, ok := h.value.(fmt.Formatter); !ok {
				t.Fatalf("%T has no Format method, so fmt prints its fields", h.value)
			}
			want := strings.TrimPrefix(fmt.Sprintf("%T", h.value), "*") + "(" + h.details + ")"
			var forms []string
			for _, secret := range h.secrets {
				forms = append(forms, secretForms(secret)...)
			}
			// Print a nil pointer of the type too, and, as fmt calls a Format
			// method with a pointer receiver on no copy, a copy of an object
			// of an exported type without a lock: only another package's code
			// copies, and go vet reports the copies of the others.
			typ := reflect.TypeOf(h.value)
			// fmt calls no Format method in an unexported field of another
			// struct, so there only a pointer keeps the secrets out: fmt
			// follows one pointer from there, but prints the next as its
			// address. A StoredKey's key is the exported Key field, which only
			// its holder can keep out of such a field.
			unexported := reflect.Indirect(reflect.ValueOf(h.value)).Type() != reflect.TypeFor[StoredKey]()
			values := []any{h.value}
			var nilValue any
			if typ.Kind() == reflect.Pointer {
				nilValue = reflect.Zero(typ).Interface()
				if token.IsExported(typ.Elem().Name()) && !hasLock(typ.Elem()) {
					values = append(values, reflect.ValueOf(h.value).Elem().Interface())
				}
			} else {
				nilValue = reflect.Zero(reflect.PointerTo(typ)).Interface()
			}

			for _, verb := range verbs {
				if got := fmt.Sprintf(verb, nilValue); strings.TrimSpace(got) != "<nil>" {
					t.Errorf("%s prints a nil %T as %q, want <nil>", verb, nilValue, got)
				}
				for _, value := range values {
					got := fmt.Sprintf(verb, value)
					if got != want {
						t.Errorf("%s prints %T as %q, want %q", verb, value, got, want)
					}
					// fmt calls Format of a value inside another value too,
					// such as an exported field of a struct that a logger
					// prints.
					containers := []string{
						got,
						fmt.Sprintf(verb, struct{ Held any }{value}),
						fmt.Sprintf(verb, []any{value}),
					}
					if unexported {
						containers = append(containers, fmt.Sprintf(verb, struct{ held any }{value}))
					}
					for _, got := range containers {
						for _, form := range forms {
							if strings.Contains(got, form) {
								t.Fatalf("%s prints a secret of %T as %q: %q", verb, value, form, got)
							}
						}
					}
				}
			}

			// A StoredKey is not safe for concurrent use: burn it before
			// printing it again.
			if sk, ok := h.value.(*StoredKey); ok {
				sk.Burn()
				if got := fmt.Sprint(h.value); got != want {
					t.Errorf("after Burn, prints %q, want %q", got, want)
				}
				return
			}

			// Burn or Close the object while printing it.
			var end func()
			switch v := h.value.(type) {
			case interface{ Burn() }:
				end = v.Burn
			case io.Closer:
				end = func() { _ = v.Close() }
			default:
				return
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				end()
			}()
			_ = fmt.Sprint(h.value)
			<-done
			if got := fmt.Sprint(h.value); got != want {
				t.Errorf("after Burn or Close, prints %q, want %q", got, want)
			}
		})
	}
}

// formatExempt lists the types of crop that need no Format method, with the
// reason.
var formatExempt = map[string]string{
	"allowedKey":            "names an algorithm",
	"challengeSecrets":      "holds a challenge's purpose and contexts, but only behind the pointer of a HashedContextChallenge",
	"ChallengeType":         "names an algorithm",
	"CipherType":            "names an algorithm",
	"CompositePublicKey":    "holds a public key",
	"compositeKeys":         "holds keys, but only behind the pointer of a CompositeKeyPair",
	"compositeSecrets":      "holds private keys, but only behind the pointer of a compositeKeys",
	"compositeParams":       "holds the constants of a key pair type",
	"CompressionType":       "names an algorithm",
	"ecdsaSignature":        "holds a signature, which is public",
	"Hash":                  "names an algorithm",
	"KeyExchangeType":       "names an algorithm",
	"KeyMakerType":          "names an algorithm",
	"KeyPairType":           "names an algorithm",
	"LooseSequenceChecker":  "holds sequence numbers",
	"MsgAuthCodeType":       "names an algorithm",
	"sessionChain":          "names the keys of a session direction",
	"sessionChains":         "records which session keys a key maker handed out",
	"sessionKey":            "holds a key, but only behind the pointers of a sessionCipher",
	"sessionSecrets":        "holds chain keys and nonces, but only behind the pointer of a sessionCipher",
	"SignatureOptions":      "holds a signature context, which is not secret",
	"storageBoundary":       "holds offsets",
	"storageCompressor":     "holds plaintext, but only behind the pointer of a storageWriter",
	"storageDecompressor":   "holds plaintext, but only in a storageReaderSecrets, or within a call of ReadAt",
	"storageFrame":          "holds plaintext only in the parts of a reader's frame, within a call",
	"StorageInfo":           "holds the caller's metadata, which the caller may print, as its plaintext",
	"storageInfoWire":       "is the encoding of StorageInfo, never handed out",
	"storageOffsets":        "holds offsets",
	"storagePart":           "holds plaintext, but only in a storageReaderSecrets, or within a call",
	"storageReaderSecrets":  "holds a reader's plaintext, but only behind the pointer of a storageReader",
	"storageStream":         "holds a stream's AEAD, but only behind the pointers of the storage writers and readers",
	"storageWriterSecrets":  "holds a writer's plaintext, but only behind the pointer of a storageWriter",
	"StrictSequenceChecker": "holds sequence numbers",
	"Suite":                 "names algorithms",
}

// TestTypesFormat checks that every type that crop defines, also inside a
// function, has a Format method or a reason in formatExempt, so that a new
// type that holds secrets does not leave fmt printing them unnoticed, and that
// secretHolders makes an object with secrets of every type with a Format
// method, so that TestFormatHidesSecrets checks that it prints none.
// Interfaces and aliases are left out: fmt prints the value inside an
// interface, and an alias is its type. It sees named types only, and by name:
// not anonymous struct types, nor the type of an alias of a type literal, nor
// a local type that shares its name with another.
func TestTypesFormat(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	types, formatted := make(map[string]bool), make(map[string]bool)
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.TypeSpec:
				if _, ok := node.Type.(*ast.InterfaceType); !ok && !node.Assign.IsValid() {
					types[node.Name.Name] = true
				}
			case *ast.FuncDecl:
				if node.Recv == nil || node.Name.Name != "Format" {
					break
				}
				recv := node.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				ident, ok := recv.(*ast.Ident)
				if !ok {
					t.Fatalf("%s: unexpected receiver of Format", fset.Position(node.Pos()))
				}
				formatted[ident.Name] = true
			}
			return true
		})
	}

	for name := range types {
		_, exempt := formatExempt[name]
		switch {
		case formatted[name] && exempt:
			t.Errorf("%s has a Format method: remove it from formatExempt", name)
		case !formatted[name] && !exempt:
			t.Errorf("%s has no Format method: if it holds secrets, give it one that calls formatSecretHolder, by value if the type is exported and has no lock, and cases in secretHolders; else add it to formatExempt with the reason", name)
		}
	}
	for name := range formatExempt {
		if !types[name] {
			t.Errorf("formatExempt lists %s, which is no type of crop", name)
		}
	}

	// Count only objects with secrets: a zero value has none to look for.
	made := make(map[string]bool)
	for _, h := range secretHolders(t) {
		typ := reflect.TypeOf(h.value)
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		made[typ.Name()] = made[typ.Name()] || len(h.secrets) > 0
	}
	for name := range formatted {
		if !made[name] {
			t.Errorf("%s has a Format method, but secretHolders makes no object of it that holds a secret, so no test checks that it prints none", name)
		}
	}
}
