package crop

// The tests that change the process-wide allow list do not call t.Parallel:
// Go runs them before it resumes any parallel test, so no other test sees the
// list they set. Each restores TestMain's list when it ends.

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
)

// restoreAllowList restores TestMain's allow list when the test ends.
func restoreAllowList(tb testing.TB) {
	tb.Helper()

	tb.Cleanup(func() {
		if err := SetAllowedAlgorithms(everyAlgorithm()...); err != nil {
			tb.Error(err)
		}
	})
}

// allowListNow returns a copy of the allow list.
func allowListNow() map[allowedKey]struct{} {
	allowed.lock.RLock()
	defer allowed.lock.RUnlock()

	return maps.Clone(allowed.algorithms)
}

// keysOf returns the allow list holding exactly the given algorithms.
func keysOf(algorithms ...Algorithm) map[allowedKey]struct{} {
	return allowedSet(algorithmKeys(algorithms))
}

// TestAllowList_Default checks that crop starts by allowing exactly the
// algorithms of LiteV1 and SolidV1, the post-quantum hybrid suites, so that a
// program that never touches the list accepts no classical-only key exchange
// or signature.
func TestAllowList_Default(t *testing.T) {
	t.Parallel()

	want := keysOf(
		KeyExchangeTypeMLKEM768X25519, KeyExchangeTypeMLKEM1024P384,
		KeyMakerTypeHKDFSHA512,
		KeyPairTypeMLDSA65Ed25519, KeyPairTypeMLDSA87ECDSAP521,
		ChallengeTypeHKDFSHA512,
		MsgAuthCodeTypeHMACSHA512,
		CipherTypeChaCha20Poly1305, CipherTypeAES256GCM,
	)
	if !maps.Equal(startAllowList, want) {
		t.Fatalf("start allow list = %v, want %v", startAllowList, want)
	}

	suites := DefaultAllowedSuites()
	if !slices.Equal(suites, []Suite{LiteV1, SolidV1}) {
		t.Fatalf("DefaultAllowedSuites() = %v", suites)
	}
	suites[0] = ClassicV1
	if DefaultAllowedSuites()[0] != LiteV1 {
		t.Fatal("DefaultAllowedSuites returned a shared slice")
	}
}

// allowListEntryPoint is one way to obtain a usable object of an algorithm.
// also lists the algorithms it needs besides alg, which the tests allow with
// it: a session cipher needs its cipher type and its key maker's type.
type allowListEntryPoint struct {
	name string
	alg  Algorithm
	also []Algorithm
	try  func() error
}

// allowListEntryPoints returns every entry point that must check the allow
// list, for every algorithm in the test lists. It makes the stored keys and
// exchange messages it needs first, so call it while every algorithm is
// allowed.
func allowListEntryPoints(t *testing.T) []allowListEntryPoint {
	t.Helper()

	var entries []allowListEntryPoint
	addWith := func(alg Algorithm, also []Algorithm, name string, try func() error) {
		entries = append(entries, allowListEntryPoint{name: alg.algorithmFamily() + " " + alg.String() + ": " + name, alg: alg, also: also, try: try})
	}
	add := func(alg Algorithm, name string, try func() error) {
		addWith(alg, nil, name, try)
	}

	for _, kxt := range allKeyExchangeTypes {
		add(kxt, "NewKeyExchange", func() error { return ignoreValue(NewKeyExchange(kxt)) })
		add(kxt, "NewKeyExchangeResponder", func() error { return ignoreValue(NewKeyExchangeResponder(kxt)) })
		add(kxt, "KeyExchangeType.New", func() error { return ignoreValue(kxt.New()) })
		add(kxt, "KeyExchangeType.NewResponder", func() error { return ignoreValue(kxt.NewResponder()) })
		add(kxt, "Suite.NewKeyExchange", func() error { return ignoreValue(Suite{keyExchange: kxt}.NewKeyExchange()) })
		add(kxt, "Suite.NewKeyExchangeResponder", func() error { return ignoreValue(Suite{keyExchange: kxt}.NewKeyExchangeResponder()) })
	}

	for _, km := range allKeyMakers {
		add(km.kmt, "NewKeyMaker", func() error { return ignoreValue(NewKeyMaker(km.kmt, NewSecret(32))) })
		add(km.kmt, "KeyMakerType.New", func() error { return ignoreValue(km.kmt.New(NewSecret(32))) })
		add(km.kmt, "Suite.NewKeyMaker", func() error { return ignoreValue(Suite{keyMaker: km.kmt}.NewKeyMaker(NewSecret(32))) })
		// MakeKeys makes a key maker of the type it is given. The key
		// exchange is built directly, so that only the key maker's check
		// is in play, and must stay unused when that check fails.
		add(km.kmt, "KeyExchange.MakeKeys", func() error {
			privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			kx := &X25519KeyExchange{privKey: privKey, pubKey: privKey.PublicKey().Bytes()}
			_, err = kx.MakeKeys(peerKey.PublicKey().Bytes(), km.kmt)
			if err != nil && kx.used {
				t.Errorf("%s: MakeKeys failed but used the key exchange", km.kmt)
			}
			return err
		})
		// The hybrid KEMs make their key maker the same way. Their responder
		// is built directly too, for an initiator's message made now.
		for _, kxt := range hybridKEMTypes {
			initiatorMsg := mustExchangeMsg(t, newKeyExchange(t, kxt, false))
			add(km.kmt, "HybridKEMKeyExchange.MakeKeys of a "+string(kxt)+" responder", func() error {
				responder := newHybridKEMKeyExchange(kxt)
				responder.responder = true
				_, err := responder.MakeKeys(initiatorMsg, km.kmt)
				if err != nil && responder.used {
					t.Errorf("%s: %s MakeKeys failed but used the key exchange", km.kmt, kxt)
				}
				return err
			})
		}
	}

	for _, kpt := range AllKeyPairTypes() {
		kp := mustNewKeyPair(t, kpt)
		private, err := kp.Export()
		if err != nil {
			t.Fatal(err)
		}
		public, err := kp.ToPublic().Export()
		if err != nil {
			t.Fatal(err)
		}
		add(kpt, "NewKeyPair", func() error { return ignoreValue(NewKeyPair(kpt)) })
		add(kpt, "KeyPairType.New", func() error { return ignoreValue(kpt.New()) })
		add(kpt, "Suite.NewKeyPair", func() error { return ignoreValue(Suite{keyPair: kpt}.NewKeyPair()) })
		add(kpt, "LoadKeyPair private", func() error { return ignoreValue(LoadKeyPair(private)) })
		add(kpt, "LoadKeyPair public", func() error { return ignoreValue(LoadKeyPair(public)) })
		if kpt == KeyPairTypeEd25519 {
			privKey := kp.(*Ed25519KeyPair).private()
			add(kpt, "MakeEd25519KeyPair", func() error { return ignoreValue(MakeEd25519KeyPair(privKey, nil)) })
		}
	}

	// A challenge derives with a key maker of its own, which its type stands
	// for, so it works also where the key maker type is not allowed.
	challengeContext := ChallengeContext{Purpose: "test", LocalID: "a", Order: ProveFirst}
	for _, ct := range allChallengeTypes {
		add(ct, "NewKeyedChallenge", func() error { return ignoreValue(NewKeyedChallenge(ct, NewSecret(32), challengeContext)) })
		add(ct, "ChallengeType.New", func() error { return ignoreValue(ct.New(NewSecret(32), challengeContext)) })
		add(ct, "Suite.NewKeyedChallenge", func() error {
			return ignoreValue(Suite{challenge: ct}.NewKeyedChallenge(NewSecret(32), challengeContext))
		})
	}

	for _, act := range allAuthCodeTypes {
		add(act, "NewAuthCodeHandler", func() error {
			return ignoreValue(NewAuthCodeHandler(act, testSignKey, testVerifyKey, NewStrictSequenceChecker()))
		})
		add(act, "MsgAuthCodeType.New", func() error {
			return ignoreValue(act.New(testSignKey, testVerifyKey, NewStrictSequenceChecker()))
		})
		add(act, "Suite.NewAuthCodeHandler", func() error {
			return ignoreValue(Suite{msgAuthCode: act}.NewAuthCodeHandler(testSignKey, testVerifyKey, NewStrictSequenceChecker()))
		})
		// Each try gets a new key maker, made without the allow list check,
		// as a key maker hands out a MAC key once.
		add(act, "NewAuthCodeHandlerFromKeyMaker", func() error {
			keyMaker, err := newKeyMaker(KeyMakerTypeHKDFSHA512, NewSecret(32))
			if err != nil {
				return err
			}
			return ignoreValue(NewAuthCodeHandlerFromKeyMaker(act, keyMaker, "test", "a", "b", NewStrictSequenceChecker()))
		})
		add(act, "Suite.NewAuthCodeHandlerFromKeyMaker", func() error {
			keyMaker, err := newKeyMaker(KeyMakerTypeHKDFSHA512, NewSecret(32))
			if err != nil {
				return err
			}
			return ignoreValue(Suite{msgAuthCode: act}.NewAuthCodeHandlerFromKeyMaker(keyMaker, "test", "a", "b", NewStrictSequenceChecker()))
		})
	}

	// A session cipher checks its cipher type, and then its key maker's type,
	// as it makes key makers of that type for its later key periods. Each try
	// gets a new key maker, made without the allow list check, as a session's
	// keys are single-use.
	newSession := func(ct CipherType, kmt KeyMakerType, viaType bool) func() error {
		return func() error {
			km, err := newKeyMaker(kmt, NewSecret(32))
			if err != nil {
				return err
			}
			if viaType {
				return ignoreValue(ct.NewSession(km, "test", "a", "b", false))
			}
			return ignoreValue(NewSessionCipher(ct, km, "test", "a", "b", false))
		}
	}
	// A storage cipher checks its cipher type, and then its key maker's type,
	// as it makes a key maker of that type for its streams' keys.
	newStorage := func(ct CipherType, kmt KeyMakerType, viaType bool) func() error {
		return func() error {
			km, err := newKeyMaker(kmt, NewSecret(32))
			if err != nil {
				return err
			}
			if viaType {
				return ignoreValue(ct.NewStorage(km, "test", 0))
			}
			return ignoreValue(NewStorageCipher(ct, km, "test", 0))
		}
	}
	for _, ct := range allCipherTypes {
		hkdf := []Algorithm{KeyMakerTypeHKDFSHA512}
		addWith(ct, hkdf, "NewSessionCipher", newSession(ct, KeyMakerTypeHKDFSHA512, false))
		addWith(ct, hkdf, "CipherType.NewSession", newSession(ct, KeyMakerTypeHKDFSHA512, true))
		addWith(ct, hkdf, "NewStorageCipher", newStorage(ct, KeyMakerTypeHKDFSHA512, false))
		addWith(ct, hkdf, "CipherType.NewStorage", newStorage(ct, KeyMakerTypeHKDFSHA512, true))
		addWith(ct, hkdf, "Suite.NewSessionCipher", func() error {
			km, err := newKeyMaker(KeyMakerTypeHKDFSHA512, NewSecret(32))
			if err != nil {
				return err
			}
			return ignoreValue(Suite{cipher: ct}.NewSessionCipher(km, "test", "a", "b", false))
		})
		addWith(ct, hkdf, "Suite.NewStorageCipher", func() error {
			km, err := newKeyMaker(KeyMakerTypeHKDFSHA512, NewSecret(32))
			if err != nil {
				return err
			}
			return ignoreValue(Suite{cipher: ct}.NewStorageCipher(km, "test", 0))
		})
		for _, km := range allKeyMakers {
			addWith(km.kmt, []Algorithm{ct}, "NewSessionCipher of "+string(ct), newSession(ct, km.kmt, false))
			addWith(km.kmt, []Algorithm{ct}, "NewStorageCipher of "+string(ct), newStorage(ct, km.kmt, false))
		}
	}
	return entries
}

// TestAllowList_EntryPoints checks that every constructor and loader of every
// algorithm fails with ErrNotAllowed unless the allow list allows that
// algorithm, and works when it does. With one algorithm allowed, every other
// algorithm still fails, so that allowing one never allows another, not even
// one of the same name in another family: the BLAKE3 key maker and the keyed
// BLAKE3 MAC. A constructor that skipped the check would let a program, or a
// peer through a stored key, use an algorithm the program refuses. The error
// does not match errors.ErrUnsupported, which a caller may answer by falling
// back to another, possibly weaker, algorithm.
func TestAllowList_EntryPoints(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)
	entries := allowListEntryPoints(t)

	// Nothing allowed but what an entry point also needs: every entry point
	// fails, and names the algorithm.
	for _, entry := range entries {
		if err := SetAllowedAlgorithms(entry.also...); err != nil {
			t.Fatal(err)
		}
		err := entry.try()
		switch {
		case !errors.Is(err, ErrNotAllowed):
			t.Errorf("%s with nothing allowed: got %v, want ErrNotAllowed", entry.name, err)
		case errors.Is(err, errors.ErrUnsupported):
			t.Errorf("%s: error %q matches errors.ErrUnsupported", entry.name, err)
		case !strings.Contains(err.Error(), entry.alg.String()):
			t.Errorf("%s: error %q does not name the algorithm", entry.name, err)
		}
	}

	// Unknown names keep their errors, as the name check comes first.
	for name, err := range map[string]error{
		"KeyExchangeType": ignoreValue(KeyExchangeType("unknown").New()),
		"responder":       ignoreValue(KeyExchangeType("unknown").NewResponder()),
		"KeyMakerType":    ignoreValue(KeyMakerType("unknown").New(NewSecret(32))),
		"KeyPairType":     ignoreValue(KeyPairType("unknown").New()),
		"LoadKeyPair":     ignoreValue(LoadKeyPair(NewStoredKey("unknown", false, NewSecret(32)))),
		"ChallengeType":   ignoreValue(ChallengeType("unknown").New(NewSecret(32), ChallengeContext{Purpose: "test", LocalID: "a", Order: ProveFirst})),
		"MsgAuthCodeType": ignoreValue(MsgAuthCodeType("unknown").New(testSignKey, testVerifyKey, NewStrictSequenceChecker())),
		"CipherType":      ignoreValue(CipherType("unknown").NewSession(nil, "test", "a", "b", false)),
		"storage":         ignoreValue(CipherType("unknown").NewStorage(nil, "test", 0)),
	} {
		if err == nil || errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s with an unknown name: got %v, want its invalid type error", name, err)
		}
	}

	// One algorithm allowed, with what an entry point also needs: its entry
	// points work, all others fail.
	for _, alg := range everyAlgorithm() {
		for _, entry := range entries {
			if err := SetAllowedAlgorithms(append([]Algorithm{alg}, entry.also...)...); err != nil {
				t.Fatal(err)
			}
			err := entry.try()
			switch {
			case entry.alg == alg && err != nil:
				t.Errorf("%s with only %s %s allowed: %v", entry.name, alg.algorithmFamily(), alg, err)
			case entry.alg != alg && !errors.Is(err, ErrNotAllowed):
				t.Errorf("%s with only %s %s allowed: got %v, want ErrNotAllowed", entry.name, alg.algorithmFamily(), alg, err)
			}
		}
	}
}

// TestAllowList_BeforeOtherChecks checks that the allow list comes before
// every check of the other arguments, so that a refused algorithm fails alike
// whatever they are, and no work is done for it.
func TestAllowList_BeforeOtherChecks(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)
	keyMaker, err := NewKeyMaker(KeyMakerTypeHKDFSHA512, NewSecret(32))
	if err != nil {
		t.Fatal(err)
	}
	// MakeKeys fails without using the key exchange, so one serves every case.
	x25519 := newKeyExchange(t, KeyExchangeTypeX25519, false)
	if err := SetAllowedAlgorithms(); err != nil {
		t.Fatal(err)
	}

	// A loader refuses a key of a refused algorithm before parsing it, and a
	// constructor refuses the algorithm whatever its other arguments.
	for _, kpt := range AllKeyPairTypes() {
		for _, isPrivate := range []bool{true, false} {
			stored := NewStoredKey(string(kpt), isPrivate, []byte{1})
			if _, err := LoadKeyPair(stored); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("LoadKeyPair of a malformed %s key (private %t): got %v, want ErrNotAllowed", kpt, isPrivate, err)
			}
		}
	}
	for _, act := range allAuthCodeTypes {
		if _, err := act.New(nil, nil, nil); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s without keys and sequence checker: got %v, want ErrNotAllowed", act, err)
		}
		if _, err := NewAuthCodeHandlerFromKeyMaker(act, keyMaker, "test", "a", "a", nil); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s from a key maker with equal parties: got %v, want ErrNotAllowed", act, err)
		}
	}
	for _, ct := range allCipherTypes {
		if _, err := ct.NewSession(nil, "test", "a", "a", true); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s session without key maker, with equal parties: got %v, want ErrNotAllowed", ct, err)
		}
		if _, err := ct.NewStorage(nil, "test", 0); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s storage without key maker: got %v, want ErrNotAllowed", ct, err)
		}
	}
	for _, ct := range allChallengeTypes {
		if _, err := ct.New(nil, ChallengeContext{}); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s challenge without a secret and a context: got %v, want ErrNotAllowed", ct, err)
		}
	}
	for _, km := range allKeyMakers {
		if _, err := km.kmt.New(nil); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s without key material: got %v, want ErrNotAllowed", km.kmt, err)
		}
		// MakeKeys refuses the key maker type before it reads the message.
		if _, err := x25519.MakeKeys(nil, km.kmt); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s from an X25519 MakeKeys without a message: got %v, want ErrNotAllowed", km.kmt, err)
		}
		for _, kxt := range hybridKEMTypes {
			responder := newHybridKEMKeyExchange(kxt)
			responder.responder = true
			if _, err := responder.MakeKeys(nil, km.kmt); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("%s from a %s MakeKeys without a message: got %v, want ErrNotAllowed", km.kmt, kxt, err)
			}
		}
	}

	// A session cipher refuses its key maker's type before the parties.
	for _, ct := range allCipherTypes {
		if err := SetAllowedAlgorithms(ct); err != nil {
			t.Fatal(err)
		}
		if _, err := ct.NewSession(keyMaker, "test", "a", "a", true); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s session from a refused key maker type, with equal parties: got %v, want ErrNotAllowed", ct, err)
		}
	}
}

// ignoreValue returns the error of a call that also returns a value.
func ignoreValue(_ any, err error) error {
	return err
}

// TestAllowList_SetAndAdd checks the allow list functions: Set replaces the
// whole list, suites and algorithms alike, Add extends it, and an invalid
// argument returns an error and changes nothing, without a panic, so that a
// mistyped name cannot silently allow less, or more, than the program meant.
func TestAllowList_SetAndAdd(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)

	lite, classic := keysOf(LiteV1.algorithms()...), keysOf(ClassicV1.algorithms()...)
	steps := []struct {
		name   string
		change func() error
		want   map[allowedKey]struct{}
	}{
		{"set suite", func() error { return SetAllowedSuites(LiteV1) }, lite},
		{"add suite", func() error { return AddAllowedSuites(ClassicV1) }, union(lite, classic)},
		{"set algorithm replaces suites", func() error { return SetAllowedAlgorithms(MsgAuthCodeTypeBLAKE3) }, keysOf(MsgAuthCodeTypeBLAKE3)},
		{"add algorithm", func() error { return AddAllowedAlgorithms(KeyMakerTypeBLAKE3) }, keysOf(MsgAuthCodeTypeBLAKE3, KeyMakerTypeBLAKE3)},
		{"set suite replaces algorithms", func() error { return SetAllowedSuites(ClassicV1) }, classic},
		{"set no suites", func() error { return SetAllowedSuites() }, keysOf()},
		{"add suites", func() error { return AddAllowedSuites(LiteV1, ClassicV1) }, union(lite, classic)},
		{"set no algorithms", func() error { return SetAllowedAlgorithms() }, keysOf()},
	}
	for _, step := range steps {
		if err := step.change(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := allowListNow(); !maps.Equal(got, step.want) {
			t.Fatalf("%s: allow list = %v, want %v", step.name, got, step.want)
		}
	}

	if err := SetAllowedSuites(LiteV1); err != nil {
		t.Fatal(err)
	}
	keyMakerType := KeyMakerTypeBLAKE3
	invalidAlgorithms := map[string]Algorithm{
		"unknown key exchange": KeyExchangeType("unknown"),
		"unknown key maker":    KeyMakerType("unknown"),
		"unknown key pair":     KeyPairType("unknown"),
		"unknown challenge":    ChallengeType(""),
		"unknown MAC":          MsgAuthCodeType("unknown"),
		"pointer":              &keyMakerType,
		"nil pointer":          (*KeyMakerType)(nil),
		"nil":                  nil,
		"embedding, unhashable": struct {
			Algorithm

			b []byte
		}{Algorithm: KeyMakerTypeBLAKE3},
		"embedding nil": struct{ Algorithm }{},
	}
	for name, alg := range invalidAlgorithms {
		for fn, change := range map[string]func() error{
			"SetAllowedAlgorithms": func() error { return SetAllowedAlgorithms(KeyPairTypeEd25519, alg) },
			"AddAllowedAlgorithms": func() error { return AddAllowedAlgorithms(KeyPairTypeEd25519, alg) },
		} {
			if err := change(); err == nil {
				t.Errorf("%s(%s): no error", fn, name)
			}
			if got := allowListNow(); !maps.Equal(got, lite) {
				t.Errorf("%s(%s) changed the allow list to %v", fn, name, got)
			}
		}
	}
	if err := AddAllowedAlgorithms(KeyPairType("unknown")); !errors.Is(err, ErrInvalidKeyPairType) {
		t.Errorf("unknown key pair type: got %v, want ErrInvalidKeyPairType", err)
	}
	for fn, change := range map[string]func() error{
		"SetAllowedSuites": func() error { return SetAllowedSuites(ClassicV1, Suite{}) },
		"AddAllowedSuites": func() error { return AddAllowedSuites(ClassicV1, Suite{}) },
	} {
		if err := change(); err == nil {
			t.Errorf("%s with a zero Suite: no error", fn)
		}
		if got := allowListNow(); !maps.Equal(got, lite) {
			t.Errorf("%s with a zero Suite changed the allow list to %v", fn, got)
		}
	}
}

// union returns the keys of both allow lists.
func union(a, b map[allowedKey]struct{}) map[allowedKey]struct{} {
	u := maps.Clone(a)
	maps.Copy(u, b)
	return u
}

// TestAllowList_Concurrent changes the allow list while constructors check
// it, so that the race detector finds an unguarded access to the
// process-wide list.
func TestAllowList_Concurrent(t *testing.T) { //nolint:paralleltest // Changes the process-wide allow list.
	restoreAllowList(t)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 100 {
				var err error
				switch i % 4 {
				case 0:
					err = SetAllowedSuites(ClassicV1)
				case 1:
					err = AddAllowedAlgorithms(KeyMakerTypeHKDFSHA512)
				case 2, 3:
					_, err = NewKeyMaker(KeyMakerTypeBLAKE3, NewSecret(32))
					if errors.Is(err, ErrNotAllowed) {
						err = nil
					}
				}
				if err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}
