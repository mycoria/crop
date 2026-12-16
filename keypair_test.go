package crop

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/fips140"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

var signTestData = []byte("The quick brown fox jumps over the lazy dog.")

func TestKeyPair(t *testing.T) {
	t.Parallel()

	for _, kpType := range AllKeyPairTypes() {
		t.Run(string(kpType), func(t *testing.T) {
			t.Parallel()

			// Generate and types.
			priv, err := kpType.New()
			if err != nil {
				t.Fatal(err)
			}
			if !priv.HasPrivate() {
				t.Fatal("new key has no private")
			}
			pub := priv.ToPublic()
			if pub.HasPrivate() {
				t.Fatal("pubkey has private")
			}

			// Sign and verify.
			sig, err := priv.Sign(signTestData)
			if err != nil {
				t.Fatal(err)
			}
			err = pub.Verify(signTestData, sig)
			if err != nil {
				t.Fatal(err)
			}
			// Any change to the data or the signature fails with
			// ErrSignatureInvalid, which callers check for.
			firstFlipped, lastFlipped := bytes.Clone(sig), bytes.Clone(sig)
			firstFlipped[0] ^= 1
			lastFlipped[len(sig)-1] ^= 1
			for name, tc := range map[string]struct{ data, sig []byte }{
				"other data":         {[]byte("other data"), sig},
				"first byte flipped": {signTestData, firstFlipped},
				"last byte flipped":  {signTestData, lastFlipped},
				"truncated":          {signTestData, sig[:len(sig)-1]},
				"extended":           {signTestData, append(slices.Clip(sig), 0)},
				"empty":              {signTestData, nil},
			} {
				if err := pub.Verify(tc.data, tc.sig); !errors.Is(err, ErrSignatureInvalid) {
					t.Errorf("Verify with %s = %v, want ErrSignatureInvalid", name, err)
				}
			}

			// Export and import the private and the public key.
			importedPriv := exportImport(t, priv)
			if !publicKeysEqual(priv.PublicKey(), importedPriv.PublicKey()) {
				t.Fatal("imported private key has another public key")
			}
			importedPub := exportImport(t, pub)
			if !publicKeysEqual(priv.PublicKey(), importedPub.PublicKey()) {
				t.Fatal("imported public key does not match")
			}
			if importedPub.HasPrivate() {
				t.Fatal("imported public key has a private key")
			}
		})
	}
}

// publicKeysEqual reports whether a and b are the same public key, using the
// Equal method that every public key type of the standard library has.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(x crypto.PublicKey) bool })
	return ok && key.Equal(b)
}

// exportImport exports the key pair, imports it again from both the text and
// the binary format, and checks that the imported key pair exports the same.
func exportImport(t *testing.T, kp KeyPair) KeyPair {
	t.Helper()

	exported, err := kp.Export()
	if err != nil {
		t.Fatal(err)
	}
	text := exported.Text()
	binary, err := exported.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	importedText, err := LoadKeyFromText(text)
	if err != nil {
		t.Fatal(err)
	}
	importedBytes, err := LoadKeyFromBytes(binary)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(importedText, importedBytes) {
		t.Fatalf("text import %s does not match binary import %s", importedText.Text(), importedBytes.Text())
	}

	imported, err := LoadKeyPair(importedText)
	if err != nil {
		t.Fatal(err)
	}
	reexported, err := imported.Export()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(exported, reexported) {
		t.Fatal("imported key pair does not export the same key")
	}
	return imported
}

func TestNewKeyPair_InvalidType(t *testing.T) {
	t.Parallel()

	if kp, err := NewKeyPair(KeyPairType("invalid")); !errors.Is(err, ErrInvalidKeyPairType) || kp != nil {
		t.Fatalf("NewKeyPair(invalid) = %v, %v; want nil, ErrInvalidKeyPairType", kp, err)
	}
	if kp, err := NewKeyPair(KeyPairTypeEd25519); err != nil || kp.Type() != KeyPairTypeEd25519 {
		t.Fatalf("NewKeyPair(Ed25519) = %v, %v", kp, err)
	}
}

func TestLoadKeyPair_RejectsInvalidKeys(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The public key part of the private key does not match its seed.
	mismatched := bytes.Clone(priv)
	mismatched[ed25519.SeedSize] ^= 1

	testCases := []struct {
		name    string
		stored  *StoredKey
		wantErr error
	}{
		{name: "nil", stored: nil, wantErr: ErrInvalidFormat},
		{name: "unknown type", stored: &StoredKey{Type: "RSA", Key: priv}, wantErr: ErrInvalidKeyPairType},
		{name: "short private", stored: &StoredKey{Type: string(KeyPairTypeEd25519), IsPrivate: true, Key: priv[:1]}, wantErr: ErrInvalidFormat},
		{name: "seed only", stored: &StoredKey{Type: string(KeyPairTypeEd25519), IsPrivate: true, Key: priv.Seed()}, wantErr: ErrInvalidFormat},
		{name: "mismatched public part", stored: &StoredKey{Type: string(KeyPairTypeEd25519), IsPrivate: true, Key: mismatched}, wantErr: ErrInvalidFormat},
		{name: "short public", stored: &StoredKey{Type: string(KeyPairTypeEd25519), Key: priv[:31]}, wantErr: ErrInvalidFormat},
		{name: "long public", stored: &StoredKey{Type: string(KeyPairTypeEd25519), Key: priv}, wantErr: ErrInvalidFormat},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kp, err := LoadKeyPair(tc.stored)
			if !errors.Is(err, tc.wantErr) || kp != nil {
				t.Fatalf("LoadKeyPair = %v, %v; want nil, %v", kp, err, tc.wantErr)
			}
		})
	}
}

func TestLoadKeyPair_CopiesKey(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stored := &StoredKey{Type: "ed25519", IsPrivate: true, Key: bytes.Clone(priv)}
	kp, err := LoadKeyPair(stored)
	if err != nil {
		t.Fatal(err)
	}

	// Clearing the stored key does not change the loaded key pair.
	clear(stored.Key)
	edkp := kp.(*Ed25519KeyPair)
	if !bytes.Equal(edkp.PrivateKeyData(), priv) || !bytes.Equal(edkp.PublicKeyData(), priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("loaded key pair changed with the stored key")
	}

	// The same holds for public keys.
	pub := priv.Public().(ed25519.PublicKey)
	stored = &StoredKey{Type: string(KeyPairTypeEd25519), Key: bytes.Clone(pub)}
	kp, err = LoadKeyPair(stored)
	if err != nil {
		t.Fatal(err)
	}
	clear(stored.Key)
	if !bytes.Equal(kp.(*Ed25519KeyPair).PublicKeyData(), pub) {
		t.Fatalf("loaded public key changed with the stored key")
	}
}

func TestMakeEd25519KeyPair(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// The public key is derived from the private key if missing.
	kp := mustMakeEd25519KeyPair(t, priv, nil)
	if !bytes.Equal(kp.PublicKeyData(), pub) || !bytes.Equal(kp.PrivateKeyData(), priv) {
		t.Fatalf("MakeEd25519KeyPair did not use or derive the given keys")
	}
	if got, ok := kp.PublicKey().(ed25519.PublicKey); !ok || !bytes.Equal(got, pub) {
		t.Fatalf("PublicKey() = %v, want %x", kp.PublicKey(), pub)
	}
	sig, err := kp.Sign(signTestData)
	if err != nil {
		t.Fatal(err)
	}
	if err := mustMakeEd25519KeyPair(t, nil, pub).Verify(signTestData, sig); err != nil {
		t.Fatalf("Verify with public key only: %v", err)
	}
	if err := kp.Verify([]byte("other data"), sig); err == nil {
		t.Fatalf("expected Verify to fail for other data")
	}
}

func TestEd25519KeyPair_InvalidKeysReturnErrors(t *testing.T) {
	t.Parallel()

	// Keys of invalid sizes return errors instead of panicking.
	for _, size := range []int{10, 31, 33, 63, 65} {
		bad := mustMakeEd25519KeyPair(t, bytes.Repeat([]byte{0x42}, size), bytes.Repeat([]byte{0x42}, size))
		if _, err := bad.Sign(signTestData); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("Sign with %d byte private key: expected size error, got %v", size, err)
		}
		if err := bad.Verify(signTestData, make([]byte, ed25519.SignatureSize)); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("Verify with %d byte public key: expected size error, got %v", size, err)
		}
	}

	// A public key is not derived from an invalid private key.
	if kp := mustMakeEd25519KeyPair(t, make(ed25519.PrivateKey, 10), nil); kp.PublicKeyData() != nil {
		t.Fatalf("public key derived from invalid private key: %x", kp.PublicKeyData())
	}

	// Missing keys.
	empty := mustMakeEd25519KeyPair(t, nil, nil)
	if _, err := empty.Sign(signTestData); !errors.Is(err, ErrNoPrivateKey) {
		t.Fatalf("Sign without private key: expected ErrNoPrivateKey, got %v", err)
	}
	if err := empty.Verify(signTestData, nil); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("Verify without public key: expected ErrNoPublicKey, got %v", err)
	}
	if _, err := empty.Export(); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("Export without keys: expected ErrNoPublicKey, got %v", err)
	}
}

// TestEd25519KeyPair_SignRejectsInconsistentKey checks that Sign refuses a
// private key whose embedded public key does not match its seed: signing with
// it would leak the private key.
func TestEd25519KeyPair_SignRejectsInconsistentKey(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}
	corrupted := bytes.Clone(priv)
	corrupted[ed25519.SeedSize] ^= 0x01 // Flip a bit in the embedded public key.

	if _, err := mustMakeEd25519KeyPair(t, corrupted, nil).Sign(signTestData); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Sign with inconsistent private key: expected ErrInvalidFormat, got %v", err)
	}
	if _, err := mustMakeEd25519KeyPair(t, priv, nil).Sign(signTestData); err != nil {
		t.Fatalf("Sign with consistent private key: %v", err)
	}
}

// TestEd25519KeyPair_Burn checks that Burn clears the private key's secret seed
// only, that the burned key pair fails with ErrBurned, and that public keys and
// exports taken before stay intact: an all-zero public key would accept forged
// signatures.
func TestEd25519KeyPair_Burn(t *testing.T) {
	t.Parallel()

	kp, err := NewKeyPair(KeyPairTypeEd25519)
	if err != nil {
		t.Fatal(err)
	}
	edkp := kp.(*Ed25519KeyPair)
	privKey := edkp.PrivateKeyData()
	pubKey := bytes.Clone(edkp.PublicKeyData())
	sharedPubKey := kp.PublicKey().(ed25519.PublicKey)
	pub := kp.ToPublic()
	exported, err := kp.Export()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kp.Sign(signTestData)
	if err != nil {
		t.Fatal(err)
	}

	kp.Burn()

	if !allZero(privKey[:ed25519.SeedSize]) {
		t.Fatalf("private key seed not cleared by Burn")
	}
	if !bytes.Equal(privKey[ed25519.SeedSize:], pubKey) {
		t.Fatalf("public key half of the private key changed by Burn")
	}
	if kp.HasPrivate() {
		t.Fatalf("burned key pair still has a private key")
	}
	if _, err := kp.Sign(signTestData); !errors.Is(err, ErrBurned) {
		t.Fatalf("Sign after Burn: expected ErrBurned, got %v", err)
	}
	if err := kp.Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
		t.Fatalf("Verify after Burn: expected ErrBurned, got %v", err)
	}
	if _, err := kp.Export(); !errors.Is(err, ErrBurned) {
		t.Fatalf("Export after Burn: expected ErrBurned, got %v", err)
	}
	if err := kp.ToPublic().Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
		t.Fatalf("Verify on the public copy of a burned key pair: expected ErrBurned, got %v", err)
	}
	if _, err := WithSignatureOptions(kp, SignatureOptions{}); !errors.Is(err, ErrBurned) {
		t.Fatalf("WithSignatureOptions after Burn: expected ErrBurned, got %v", err)
	}
	if !bytes.Equal(sharedPubKey, pubKey) {
		t.Fatalf("public key returned by PublicKey changed by Burn")
	}
	if edkp.pubKeyValid {
		t.Fatalf("burned key pair still marked as validated")
	}
	if err := pub.Verify(signTestData, sig); err != nil {
		t.Fatalf("public copy does not verify after Burn: %v", err)
	}
	if allZero(exported.Key) {
		t.Fatalf("exported key cleared by Burn")
	}
	if _, err := LoadKeyPair(exported); err != nil {
		t.Fatalf("exported key does not load after Burn: %v", err)
	}
}

// TestEd25519KeyPair_BurnKeepsAliasedPublicKey checks that Burn leaves a public
// key that shares memory with the private key intact, so that it still verifies
// and never becomes the all-zero key, which accepts forged signatures.
func TestEd25519KeyPair_BurnKeepsAliasedPublicKey(t *testing.T) {
	t.Parallel()

	_, privKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := ed25519.PublicKey(privKey[ed25519.SeedSize:])
	kp := mustMakeEd25519KeyPair(t, privKey, pubKey)
	sig, err := kp.Sign(signTestData)
	if err != nil {
		t.Fatal(err)
	}

	kp.Burn()

	if !allZero(privKey[:ed25519.SeedSize]) {
		t.Fatalf("private key seed not cleared by Burn")
	}
	if !ed25519.Verify(pubKey, signTestData, sig) {
		t.Fatalf("aliased public key changed by Burn")
	}
}

// TestEd25519KeyPair_BurnClearsOddSizedPrivateKey checks that Burn clears all
// of a private key that is not 64 bytes, as it has no public key part to keep.
func TestEd25519KeyPair_BurnClearsOddSizedPrivateKey(t *testing.T) {
	t.Parallel()

	privKey := bytes.Repeat([]byte{0xAB}, 40)
	mustMakeEd25519KeyPair(t, privKey, nil).Burn()
	if !allZero(privKey) {
		t.Fatalf("private key of %d bytes not fully cleared by Burn", len(privKey))
	}
}

// edwardsParams returns the field prime p and the curve constant d of edwards25519.
func edwardsParams() (p, d *big.Int) {
	p = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	d = new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), p))
	return p, d.Mod(d, p)
}

// onCurve returns whether y is the y-coordinate of a point on edwards25519,
// -x² + y² = 1 + d·x²·y², which is when x² = (y² - 1) / (d·y² + 1) is a square.
func onCurve(y *big.Int) bool {
	p, d := edwardsParams()
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	v := new(big.Int).Add(new(big.Int).Mul(d, y2), big.NewInt(1))
	x2 := new(big.Int).Mul(u, new(big.Int).ModInverse(v.Mod(v, p), p))
	return new(big.Int).ModSqrt(x2.Mod(x2, p), p) != nil
}

// TestLoadKeyPair_RejectsInvalidPoints checks that public keys must be the
// canonical encoding of a point on the curve.
func TestLoadKeyPair_RejectsInvalidPoints(t *testing.T) {
	t.Parallel()

	p, _ := edwardsParams()
	encode := func(y *big.Int) []byte { // Little endian, sign bit not set.
		key := make([]byte, ed25519.PublicKeySize)
		y.FillBytes(key)
		slices.Reverse(key)
		return key
	}
	load := func(key []byte) error {
		_, err := LoadKeyPair(&StoredKey{Type: string(KeyPairTypeEd25519), Key: key})
		return err
	}

	// y = 2 is not on the curve.
	if onCurve(big.NewInt(2)) {
		t.Fatal("test setup: y = 2 is on the curve")
	}
	if err := load(encode(big.NewInt(2))); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("point not on the curve: expected ErrInvalidFormat, got %v", err)
	}

	// Points with y < 19 also have the non-canonical encoding y+p.
	for y := range int64(19) {
		if y < 2 || !onCurve(big.NewInt(y)) {
			continue // y = 0 and 1 are of small order.
		}
		if err := load(encode(big.NewInt(y))); err != nil {
			t.Fatalf("canonical point y=%d: unexpected error: %v", y, err)
		}
		if err := load(encode(new(big.Int).Add(big.NewInt(y), p))); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("non-canonical point y=%d+p: expected ErrInvalidFormat, got %v", y, err)
		}
		// Verify also rejects non-canonical keys that did not go through LoadKeyPair.
		nonCanonical := mustMakeEd25519KeyPair(t, nil, encode(new(big.Int).Add(big.NewInt(y), p)))
		if err := nonCanonical.Verify(signTestData, make([]byte, ed25519.SignatureSize)); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("Verify with non-canonical point y=%d+p: expected ErrInvalidFormat, got %v", y, err)
		}
		return
	}
	t.Fatal("test setup: no point with 2 <= y < 19 found")
}

// smallOrderEncodings derives the encodings, without the sign bit, of all
// Ed25519 points of small order, independently of ed25519SmallOrderKeys:
// the points with y = 1 (order 1), y = -1 (order 2), y = 0 (order 4) and
// y² = (-1 ± √(1+d)) / d (order 8), plus the non-canonical encodings y+p.
func smallOrderEncodings(t *testing.T) map[[ed25519.PublicKeySize]byte]bool {
	t.Helper()

	p, d := edwardsParams()

	ys := []*big.Int{big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1)), big.NewInt(0)}
	sqrt1d := new(big.Int).ModSqrt(new(big.Int).Add(d, big.NewInt(1)), p)
	if sqrt1d == nil {
		t.Fatal("1+d is not a square")
	}
	dInv := new(big.Int).ModInverse(d, p)
	for _, root := range []*big.Int{sqrt1d, new(big.Int).Neg(sqrt1d)} {
		y2 := new(big.Int).Sub(root, big.NewInt(1))
		y2.Mul(y2, dInv).Mod(y2, p)
		if y := new(big.Int).ModSqrt(y2, p); y != nil {
			ys = append(ys, y, new(big.Int).Sub(p, y))
		}
	}

	encodings := make(map[[ed25519.PublicKeySize]byte]bool)
	for _, y := range ys {
		for _, v := range []*big.Int{y, new(big.Int).Add(y, p)} {
			if v.BitLen() > 255 {
				continue // Not encodable.
			}
			var key [ed25519.PublicKeySize]byte
			v.FillBytes(key[:])
			slices.Reverse(key[:]) // Little endian.
			encodings[key] = true
		}
	}
	return encodings
}

// TestEd25519KeyPair_ValidationMemoization checks that only validating
// constructors mark the public key as validated, and that a key pair made
// from raw material is re-validated on every Verify, so corrupting the
// aliased key slice after a successful Verify cannot bypass validation.
func TestEd25519KeyPair_ValidationMemoization(t *testing.T) {
	t.Parallel()

	generated, err := NewKeyPair(KeyPairTypeEd25519)
	if err != nil {
		t.Fatal(err)
	}
	loaded := exportImport(t, generated)
	for name, kp := range map[string]KeyPair{
		"generated": generated,
		"loaded":    loaded,
		"to public": generated.ToPublic(),
	} {
		if !kp.(*Ed25519KeyPair).pubKeyValid {
			t.Fatalf("%s key pair: public key not marked as validated", name)
		}
	}

	// A pair made from raw material is validated on every use.
	pubKey := bytes.Clone(generated.(*Ed25519KeyPair).pubKey)
	made := mustMakeEd25519KeyPair(t, nil, pubKey)
	if made.pubKeyValid {
		t.Fatal("made key pair: public key marked as validated")
	}
	// ToPublic owns its clone, so it validates a valid key once; an invalid
	// key stays unvalidated and keeps failing in Verify.
	if !made.ToPublic().(*Ed25519KeyPair).pubKeyValid {
		t.Fatal("ToPublic of valid made key pair: public key not marked as validated")
	}
	badPub := mustMakeEd25519KeyPair(t, nil, ed25519SmallOrderKeys[2][:]).ToPublic().(*Ed25519KeyPair)
	if badPub.pubKeyValid {
		t.Fatal("ToPublic of small-order key pair: public key marked as validated")
	}
	if err := badPub.Verify(signTestData, make([]byte, ed25519.SignatureSize)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Verify with small-order ToPublic copy: expected ErrInvalidFormat, got %v", err)
	}
	sig, err := generated.Sign(signTestData)
	if err != nil {
		t.Fatal(err)
	}
	if err := made.Verify(signTestData, sig); err != nil {
		t.Fatalf("Verify with valid key: %v", err)
	}
	// Corrupt the public key through the aliased slice: the next Verify must
	// reject it although the previous Verify succeeded.
	copy(pubKey, ed25519SmallOrderKeys[2][:])
	if err := made.Verify(signTestData, sig); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("Verify with corrupted key: expected ErrInvalidFormat, got %v", err)
	}
}

// TestEd25519_SmallOrderPublicKeysAreRejected checks that the list of small
// order keys is complete, that every such key accepts a forged signature, and
// that such keys are neither loaded nor used for verification.
func TestEd25519_SmallOrderPublicKeysAreRejected(t *testing.T) {
	t.Parallel()

	want := smallOrderEncodings(t)
	if len(want) != len(ed25519SmallOrderKeys) {
		t.Fatalf("derived %d small order encodings, list has %d", len(want), len(ed25519SmallOrderKeys))
	}
	for _, key := range ed25519SmallOrderKeys {
		if !want[key] {
			t.Fatalf("listed key %x is not a derived small order encoding", key)
		}
	}

	// A signature with R set to the identity point and S = 0 is valid for a
	// small order public key A whenever [k]A is the identity.
	forged := make([]byte, ed25519.SignatureSize)
	forged[0] = 1
	forgedMsg := func(key []byte) []byte {
		for i := range 200 {
			msg := []byte("message " + strconv.Itoa(i))
			if ed25519.Verify(key, msg, forged) {
				return msg
			}
		}
		return nil
	}

	for weak := range want {
		for _, signBit := range []byte{0, 0x80} {
			key := bytes.Clone(weak[:])
			key[ed25519.PublicKeySize-1] |= signBit

			msg := forgedMsg(key)
			if msg == nil && signBit == 0 {
				t.Fatalf("small order key %x does not accept a forged signature", key)
			}
			if kp, err := LoadKeyPair(&StoredKey{Type: string(KeyPairTypeEd25519), Key: key}); !errors.Is(err, ErrInvalidFormat) || kp != nil {
				t.Fatalf("LoadKeyPair(%x) = %v, %v; want nil, ErrInvalidFormat", key, kp, err)
			}
			if err := mustMakeEd25519KeyPair(t, nil, key).Verify(msg, forged); !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("Verify with small order key %x: expected ErrInvalidFormat, got %v", key, err)
			}
		}
	}

	// Generated keys are never of small order.
	for range 100 {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if hasSmallOrder(pub) {
			t.Fatalf("hasSmallOrder(%x) = true for a generated key", pub)
		}
	}
}

// TestEd25519KeyPair_BurnDuringUse checks that burning a key pair while it is
// in use never yields a signature that does not verify, as a signature made
// with a partly cleared private key leaks the private key, also through a
// configured key pair, which shares the keys that Burn clears. Run with -race.
func TestEd25519KeyPair_BurnDuringUse(t *testing.T) {
	t.Parallel()

	for _, configure := range []bool{false, true} {
		for range 20 {
			kp, err := NewKeyPair(KeyPairTypeEd25519)
			if err != nil {
				t.Fatal(err)
			}
			signer := kp
			if configure {
				signer = mustWithOptions(t, kp, SignatureOptions{Context: []byte("context")})
			}
			pub := signer.ToPublic()

			var wg sync.WaitGroup
			for range 4 {
				wg.Go(func() {
					for range 20 {
						sig, err := signer.Sign(signTestData)
						switch {
						case errors.Is(err, ErrBurned):
							return
						case err != nil:
							t.Errorf("configured: %t: Sign: %v", configure, err)
							return
						}
						if err := pub.Verify(signTestData, sig); err != nil {
							t.Errorf("configured: %t: signature made during Burn does not verify: %v", configure, err)
							return
						}
						_ = signer.Verify(signTestData, sig)
						_, _ = signer.Export()
					}
				})
			}
			wg.Go(kp.Burn)
			wg.Wait()
		}
	}
}

// TestEd25519KeyPair_AccessorsDuringBurn checks with -race that every accessor
// is safe to call while the key pair is burned, also on a configured key pair,
// which shares the keys and the lock. Each accessor runs in its own goroutine,
// so that no other locked call hides a missing lock.
func TestEd25519KeyPair_AccessorsDuringBurn(t *testing.T) {
	t.Parallel()

	for _, configure := range []bool{false, true} {
		for range 10 {
			kp, err := NewKeyPair(KeyPairTypeEd25519)
			if err != nil {
				t.Fatal(err)
			}
			accessed := kp
			if configure {
				accessed = mustWithOptions(t, kp, SignatureOptions{Context: []byte("context")})
			}
			edkp := accessed.(*Ed25519KeyPair)

			var wg sync.WaitGroup
			for _, access := range []func(){
				func() { _ = edkp.PublicKey() },
				func() { _ = edkp.HasPrivate() },
				func() { _ = edkp.ToPublic() },
				func() { _ = edkp.PublicKeyData() },
				func() { _ = edkp.PrivateKeyData() },
				func() { _, _ = edkp.Export() },
			} {
				wg.Go(access)
			}
			wg.Go(kp.Burn)
			wg.Wait()
		}
	}
}

// TestEd25519KeyPair_CopiesPublicKeys checks that ToPublic and Export return
// public keys that do not share memory with the key pair.
func TestEd25519KeyPair_CopiesPublicKeys(t *testing.T) {
	t.Parallel()

	kp, err := NewKeyPair(KeyPairTypeEd25519)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := kp.Sign(signTestData)
	if err != nil {
		t.Fatal(err)
	}
	pub := kp.ToPublic()
	exported, err := pub.Export()
	if err != nil {
		t.Fatal(err)
	}

	// Clearing the exported key leaves the public key pair intact, and clearing
	// the public key pair leaves the original intact.
	clear(exported.Key)
	if err := pub.Verify(signTestData, sig); err != nil {
		t.Fatalf("public key pair changed with its export: %v", err)
	}
	clear(pub.(*Ed25519KeyPair).pubKey)
	if err := kp.Verify(signTestData, sig); err != nil {
		t.Fatalf("key pair changed with its public copy: %v", err)
	}

	// The public key accessors return copies: mutating them must not change
	// the key the pair verifies with.
	clear(kp.(*Ed25519KeyPair).PublicKeyData())
	clear(kp.PublicKey().(ed25519.PublicKey))
	if err := kp.Verify(signTestData, sig); err != nil {
		t.Fatalf("key pair changed with an accessor copy: %v", err)
	}
}

// otherKeyPair is a KeyPair implementation outside crop.
type otherKeyPair struct{ KeyPair }

// TestWithSignatureOptions_Ed25519AndOthers checks that WithSignatureOptions
// gives an Ed25519 key pair a context in a new key pair of the same type, which
// copies the context and shares the keys (TestWithSignatureOptions_Ed25519Burn
// checks Burn); that an empty context returns the key pair itself; that a
// configured key pair exposes the keys it shares; that it and its ToPublic
// reject new options, which would drop the context; that a zero
// Ed25519KeyPair stays one without panicking; and that nil and other KeyPair
// implementations are rejected instead of silently ignoring the options.
func TestWithSignatureOptions_Ed25519AndOthers(t *testing.T) {
	t.Parallel()

	kp := mustNewKeyPair(t, KeyPairTypeEd25519)
	for _, opts := range []SignatureOptions{{}, {RequireLowS: true}, {Context: []byte{}}} {
		if got, err := WithSignatureOptions(kp, opts); err != nil || got != kp {
			t.Fatalf("Ed25519 with %+v = %v, %v; want the key pair itself", opts, got, err)
		}
	}

	ctx := []byte("context A")
	configured := mustWithOptions(t, kp, SignatureOptions{Context: ctx})
	if _, ok := configured.(*Ed25519KeyPair); !ok || configured == kp {
		t.Fatalf("Ed25519 with a context = %T, want a new *Ed25519KeyPair", configured)
	}
	sig := mustSignWith(t, configured, signTestData)
	clear(ctx)
	if err := configured.Verify(signTestData, sig); err != nil {
		t.Fatalf("context changed with the caller's slice: %v", err)
	}
	stored, err := kp.Export()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := configured.Export(); err != nil || !configured.HasPrivate() ||
		!bytes.Equal(got.Key, stored.Key) ||
		!bytes.Equal(configured.(*Ed25519KeyPair).PublicKeyData(), kp.(*Ed25519KeyPair).PublicKeyData()) ||
		!bytes.Equal(configured.(*Ed25519KeyPair).PrivateKeyData(), kp.(*Ed25519KeyPair).PrivateKeyData()) {
		t.Fatalf("configured key pair does not expose the keys it shares (Export: %v)", err)
	}
	for _, again := range []KeyPair{configured, configured.ToPublic()} {
		for _, opts := range []SignatureOptions{{}, {Context: []byte("context B")}} {
			_, err := WithSignatureOptions(again, opts)
			if !errors.Is(err, ErrUnsupported) || !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("configuring a configured key pair with %+v: %v, want ErrUnsupported", opts, err)
			}
		}
	}

	// A zero Ed25519KeyPair stays one, without panicking.
	zero := mustWithOptions(t, &Ed25519KeyPair{}, SignatureOptions{Context: []byte("context")})
	if _, err := zero.Sign(signTestData); !errors.Is(err, ErrNoPrivateKey) {
		t.Fatalf("Sign on a configured zero key pair: %v, want ErrNoPrivateKey", err)
	}
	if err := zero.Verify(signTestData, sig); !errors.Is(err, ErrNoPublicKey) {
		t.Fatalf("Verify on a configured zero key pair: %v, want ErrNoPublicKey", err)
	}

	for name, other := range map[string]KeyPair{
		"nil":                   nil,
		"nil *Ed25519KeyPair":   (*Ed25519KeyPair)(nil),
		"nil *CompositeKeyPair": (*CompositeKeyPair)(nil),
		"another KeyPair":       otherKeyPair{kp},
	} {
		if got, err := WithSignatureOptions(other, SignatureOptions{}); !errors.Is(err, ErrUnsupported) || got != nil {
			t.Errorf("%s: WithSignatureOptions = %v, %v; want nil, ErrUnsupported", name, got, err)
		}
	}
}

// TestWithSignatureOptions_Ed25519Burn checks that Burn on an Ed25519 key pair
// or on one configured from it burns both, which share their keys: every call
// that can fail fails with ErrBurned, also through ToPublic, and the shared
// seed is cleared.
func TestWithSignatureOptions_Ed25519Burn(t *testing.T) {
	t.Parallel()

	for _, burnConfigured := range []bool{false, true} {
		kp := mustNewKeyPair(t, KeyPairTypeEd25519)
		configured := mustWithOptions(t, kp, SignatureOptions{Context: []byte("context")})
		seed := kp.(*Ed25519KeyPair).PrivateKeyData()[:ed25519.SeedSize]
		sig := mustSignWith(t, configured, signTestData)
		if burnConfigured {
			configured.Burn()
		} else {
			kp.Burn()
		}
		for _, kp := range []KeyPair{kp, configured} {
			if _, err := kp.Sign(signTestData); !errors.Is(err, ErrBurned) {
				t.Fatalf("Sign on a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
			if err := kp.Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
				t.Fatalf("Verify on a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
			if err := kp.ToPublic().Verify(signTestData, sig); !errors.Is(err, ErrBurned) {
				t.Fatalf("Verify on the public key of a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
			if _, err := kp.Export(); !errors.Is(err, ErrBurned) {
				t.Fatalf("Export on a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
			if _, err := WithSignatureOptions(kp, SignatureOptions{Context: []byte("context B")}); !errors.Is(err, ErrBurned) {
				t.Fatalf("WithSignatureOptions on a key pair whose shared keys were burned: %v, want ErrBurned", err)
			}
		}
		if !allZero(seed) {
			t.Fatal("Burn left the shared seed")
		}
	}
}

// TestEd25519KeyPair_FIPS140OnlyMode checks Go's FIPS 140-only mode, which
// does not allow Ed25519ctx: a context for an Ed25519 key pair fails with its
// own error, and so do Sign and Verify of a key pair configured outside the
// mode's enforcement, rather than reporting the refusal as an invalid
// signature; pure Ed25519 works. GODEBUG=fips140=only takes effect only at
// startup, so the test runs itself again in that mode.
func TestEd25519KeyPair_FIPS140OnlyMode(t *testing.T) {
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

	kp := mustNewKeyPair(t, KeyPairTypeEd25519)
	if err := kp.Verify(signTestData, mustSignWith(t, kp, signTestData)); err != nil {
		t.Fatalf("pure Ed25519: %v", err)
	}
	opts := SignatureOptions{Context: []byte("context")}
	if _, err := WithSignatureOptions(kp, opts); !errors.Is(err, errEd25519ctxFIPS140Only) {
		t.Errorf("Ed25519 with a context: got %v, want errEd25519ctxFIPS140Only", err)
	}
	var configured KeyPair
	var sig []byte
	fips140.WithoutEnforcement(func() {
		configured = mustWithOptions(t, kp, opts)
		sig = mustSignWith(t, configured, signTestData)
	})
	if _, err := configured.Sign(signTestData); !errors.Is(err, errEd25519ctxFIPS140Only) {
		t.Errorf("Sign with a context: got %v, want errEd25519ctxFIPS140Only", err)
	}
	if err := configured.Verify(signTestData, sig); !errors.Is(err, errEd25519ctxFIPS140Only) {
		t.Errorf("Verify with a context: got %v, want errEd25519ctxFIPS140Only", err)
	}
}

// TestKeyPair_Context checks for every key pair type that a signature
// verifies only with the context it was made with, the empty one included,
// also through ToPublic and with the longest context, so that signatures of
// one use of a key cannot be passed off as another's.
func TestKeyPair_Context(t *testing.T) {
	t.Parallel()

	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(t, kpt)
		contexts := map[string][]byte{
			"none":    nil,
			"A":       []byte("context A"),
			"B":       []byte("context B"),
			"longest": bytes.Repeat([]byte{0xC}, 255),
		}
		configured := map[string]KeyPair{}
		for name, ctx := range contexts {
			configured[name] = mustWithOptions(t, kp, SignatureOptions{Context: ctx})
		}
		configured["none"] = kp // The unconfigured key pair has the empty context.

		for signName, signer := range configured {
			sig := mustSignWith(t, signer, signTestData)
			for verifyName, verifier := range configured {
				for _, kp := range []KeyPair{verifier, verifier.ToPublic()} {
					err := kp.Verify(signTestData, sig)
					switch {
					case signName == verifyName && err != nil:
						t.Errorf("%s: signed with %s, does not verify: %v", kpt, signName, err)
					case signName != verifyName && !errors.Is(err, ErrSignatureInvalid):
						t.Errorf("%s: signed with %s, verified with %s: %v, want ErrSignatureInvalid", kpt, signName, verifyName, err)
					}
				}
			}
		}
	}
}
