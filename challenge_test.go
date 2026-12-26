package crop

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// TestKeyedChallenge_Mutual checks the exchange in which both sides prove, in
// the order that protects the second side: a peer that has not proved itself
// gets no response from it.
func TestKeyedChallenge_Mutual(t *testing.T) {
	t.Parallel()

	for _, ct := range allChallengeTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			secret := NewSecret(32)
			a := newChallengeSide(t, ct, secret, "a", ProveFirst)
			b := newChallengeSide(t, ct, secret, "b", ProveSecond)
			challengeA, challengeB := a.GetChallenge(), b.GetChallenge()
			if len(challengeA) != 32 || len(challengeB) != 32 || bytes.Equal(challengeA, challengeB) {
				t.Fatalf("got challenges %x and %x, want two different ones of 32 bytes", challengeA, challengeB)
			}

			if response, err := b.MakeResponse("a", challengeA); !errors.Is(err, errChallengePeerFirst) || response != nil {
				t.Fatalf("second side before its peer proved: got %x, %v, want errChallengePeerFirst", response, err)
			}
			responseA := mustRespond(t, a, "b", challengeB)
			mustAccept(t, b, "a", responseA)
			responseB := mustRespond(t, b, "a", challengeA)
			mustAccept(t, a, "b", responseB)
			if len(responseA) != 32 || len(responseB) != 32 || bytes.Equal(responseA, responseB) {
				t.Fatalf("got responses %x and %x, want two different ones of 32 bytes", responseA, responseB)
			}
		})
	}
}

// TestKeyedChallenge_OneWay checks the exchange in which one side proves and
// the other only checks, and that neither does the other's part.
func TestKeyedChallenge_OneWay(t *testing.T) {
	t.Parallel()

	for _, ct := range allChallengeTypes {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()

			secret := NewSecret(32)
			prover := newChallengeSide(t, ct, secret, "prover", ProveOnly)
			checker := newChallengeSide(t, ct, secret, "checker", CheckOnly)

			if challenge := prover.GetChallenge(); challenge != nil {
				t.Errorf("a side that only proves has the challenge %x, want none", challenge)
			}
			response := mustRespond(t, prover, "checker", checker.GetChallenge())
			if err := prover.CheckResponse("checker", response); !errors.Is(err, errChallengeProveOnly) {
				t.Errorf("CheckResponse of a side that only proves: got %v, want errChallengeProveOnly", err)
			}
			// The checker never proves: neither to a peer that has proved nothing,
			// which could test guesses of the secret, nor to one that has.
			refusesToProve := func(state string) {
				if got, err := checker.MakeResponse("prover", NewSecret(32)); !errors.Is(err, errChallengeCheckOnly) || got != nil {
					t.Errorf("MakeResponse of a side that only checks, %s its peer proved: got %x, %v, want errChallengeCheckOnly", state, got, err)
				}
			}
			refusesToProve("before")
			mustAccept(t, checker, "prover", response)
			refusesToProve("after")
		})
	}
}

// TestKeyedChallenge_RefusesForgedResponses feeds a side the responses that an
// attacker, or a peer that is set up wrongly, can get or make, and checks that
// it accepts none of them, but still accepts its genuine peer afterwards.
func TestKeyedChallenge_RefusesForgedResponses(t *testing.T) {
	t.Parallel()

	const ct = ChallengeTypeHKDFSHA512
	secret := NewSecret(32)
	genuine := ChallengeContext{Purpose: testPurpose, LocalID: "a", Order: ProveFirst}
	otherPurpose := ChallengeContext{Purpose: "other", LocalID: "a", Order: ProveFirst}
	// b also runs an exchange with m in the other order, in which m sends b
	// its own challenge back.
	reflected := ChallengeContext{Purpose: testPurpose, LocalID: "b", Order: ProveFirst}
	earlier := mustRespond(t, newChallengeSideFor(t, ct, secret, genuine), "b", NewSecret(32))

	for _, tc := range []struct {
		name string
		// ct, secret and ctx are those of the side that makes the response,
		// madeFor is the remote ID that it is given.
		ct      ChallengeType
		secret  []byte
		ctx     ChallengeContext
		madeFor string
		// claimed is whom the response is said to come from.
		claimed string
		// forge, if set, makes the attacker's response of the genuine one.
		forge func(response, challenge []byte) []byte
	}{
		{"another secret", ct, NewSecret(32), genuine, "b", "a", nil},
		{"another purpose", ct, secret, otherPurpose, "b", "a", nil},
		{"another challenge type", ChallengeTypeBLAKE3, secret, genuine, "b", "a", nil},
		// a proved itself to m, which passes the response on as its own, or as
		// a's.
		{"passed on as the attacker's", ct, secret, genuine, "m", "m", nil},
		{"passed on as the peer's", ct, secret, genuine, "m", "a", nil},
		{"made for this side, claimed by another", ct, secret, genuine, "b", "m", nil},
		{"reflected", ct, secret, reflected, "m", "m", nil},
		{"reflected, claimed by this side", ct, secret, reflected, "m", "b", nil},

		{"to another challenge", ct, secret, genuine, "b", "a", func(_, _ []byte) []byte { return earlier }},
		{"one bit flipped", ct, secret, genuine, "b", "a", func(response, _ []byte) []byte { return flipped(response, 31) }},
		{"cut short", ct, secret, genuine, "b", "a", func(response, _ []byte) []byte { return response[:31] }},
		{"one byte more", ct, secret, genuine, "b", "a", func(response, _ []byte) []byte { return append(response, 0) }},
		{"none", ct, secret, genuine, "b", "a", func(_, _ []byte) []byte { return nil }},
		{"zeros", ct, secret, genuine, "b", "a", func(_, _ []byte) []byte { return make([]byte, 32) }},
		{"huge", ct, secret, genuine, "b", "a", func(_, _ []byte) []byte { return make([]byte, 1000) }},
		{"the challenge itself", ct, secret, genuine, "b", "a", func(_, challenge []byte) []byte { return challenge }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := newChallengeSide(t, ct, secret, "b", ProveSecond)
			challenge := b.GetChallenge()
			response := mustRespond(t, newChallengeSideFor(t, tc.ct, tc.secret, tc.ctx), tc.madeFor, challenge)
			if tc.forge != nil {
				response = tc.forge(response, challenge)
			}
			wantErr := ErrChallengeFailed
			if tc.claimed == "b" {
				wantErr = errChallengeOwnID
			}
			if err := b.CheckResponse(tc.claimed, response); !errors.Is(err, wantErr) {
				t.Fatalf("got %v, want %v", err, wantErr)
			}
			if proof, err := b.MakeResponse(tc.claimed, NewSecret(32)); !errors.Is(err, errChallengePeerFirst) || proof != nil {
				t.Fatalf("proof for a peer that proved nothing: got %x, %v, want errChallengePeerFirst", proof, err)
			}
			mustAccept(t, b, "a", mustRespond(t, newChallengeSideFor(t, ct, secret, genuine), "b", challenge))
		})
	}
}

// TestKeyedChallenge_SeparatesIDs checks that a response binds each ID as a
// field of its own. Joined, the IDs "ab" and "c" would equal "a" and "bc", and
// a response that ab made for c would prove to bc that it comes from a.
func TestKeyedChallenge_SeparatesIDs(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	bc := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "bc", CheckOnly)
	ab := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "ab", ProveOnly)
	if err := bc.CheckResponse("a", mustRespond(t, ab, "c", bc.GetChallenge())); !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("response of ab for c, as one of a for bc: got %v, want ErrChallengeFailed", err)
	}
}

// TestKeyedChallenge_OrdersMustPair checks that a response is accepted only
// where the orders of the two sides are a pair, so that two sides that are set
// up differently notice at once.
func TestKeyedChallenge_OrdersMustPair(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	pairs := map[ProofOrder]ProofOrder{ProveFirst: ProveSecond, ProveSecond: ProveFirst, ProveOnly: CheckOnly}
	for prover, pair := range pairs {
		for _, checker := range []ProofOrder{ProveFirst, ProveSecond, CheckOnly} {
			a := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", prover)
			b := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", checker)
			if prover == ProveSecond {
				// Let a's peer prove first.
				first := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", ProveFirst)
				mustAccept(t, a, "b", mustRespond(t, first, "a", a.GetChallenge()))
			}
			err := b.CheckResponse("a", mustRespond(t, a, "b", b.GetChallenge()))
			if checker == pair && err != nil || checker != pair && !errors.Is(err, ErrChallengeFailed) {
				t.Errorf("response of order %d, checked in order %d: got %v", prover, checker, err)
			}
		}
	}
}

// TestKeyedChallenge_OnePeer checks that an exchange stays with the peer of its
// first successful call. Otherwise a side could prove itself to one peer and
// accept another holder of the secret, while the first peer believes that it
// finished the exchange with this side.
func TestKeyedChallenge_OnePeer(t *testing.T) {
	t.Parallel()

	const ct = ChallengeTypeHKDFSHA512
	secret := NewSecret(32)

	t.Run("proved to b, then checks m", func(t *testing.T) {
		t.Parallel()

		a := newChallengeSide(t, ct, secret, "a", ProveFirst)
		challengeA := a.GetChallenge()
		// b and m both know the secret, and a proves itself to b.
		answer := func(id string) []byte {
			peer := newChallengeSide(t, ct, secret, id, ProveSecond)
			first := newChallengeSide(t, ct, secret, "a", ProveFirst)
			mustAccept(t, peer, "a", mustRespond(t, first, id, peer.GetChallenge()))
			return mustRespond(t, peer, "a", challengeA)
		}
		mustRespond(t, a, "b", NewSecret(32))
		if err := a.CheckResponse("m", answer("m")); !errors.Is(err, errChallengeOtherID) {
			t.Fatalf("response of m, after proving to b: got %v, want errChallengeOtherID", err)
		}
		mustAccept(t, a, "b", answer("b"))
	})

	t.Run("accepted m, then proves to b", func(t *testing.T) {
		t.Parallel()

		for _, order := range []ProofOrder{ProveFirst, ProveSecond} {
			a := newChallengeSide(t, ct, secret, "a", order)
			m := newChallengeSide(t, ct, secret, "m", order.peer())
			if order == ProveFirst {
				first := newChallengeSide(t, ct, secret, "a", ProveFirst)
				mustAccept(t, m, "a", mustRespond(t, first, "m", m.GetChallenge()))
			}
			mustAccept(t, a, "m", mustRespond(t, m, "a", a.GetChallenge()))
			if response, err := a.MakeResponse("b", NewSecret(32)); !errors.Is(err, errChallengeOtherID) || response != nil {
				t.Errorf("order %d: response for b, after accepting m: got %x, %v, want errChallengeOtherID", order, response, err)
			}
			mustRespond(t, a, "m", NewSecret(32))
		}
	})
}

// TestKeyedChallenge_SingleUse checks that a challenge accepts one response and
// makes one. A second side that is kept after its peer proved the secret would
// otherwise prove it to whoever claims the peer's ID next.
func TestKeyedChallenge_SingleUse(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	a := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", ProveFirst)
	b := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", ProveSecond)

	response := mustRespond(t, a, "b", b.GetChallenge())
	mustAccept(t, b, "a", response)
	if err := b.CheckResponse("a", response); !errors.Is(err, ErrCannotReuse) {
		t.Errorf("replayed response: got %v, want ErrCannotReuse", err)
	}

	mustRespond(t, b, "a", a.GetChallenge())
	// Someone who knows no secret connects later and claims to be a.
	for name, kc := range map[string]*KeyedChallenge{"a": a, "b": b} {
		for _, remoteID := range []string{"a", "b", "m"} {
			if got, err := kc.MakeResponse(remoteID, NewSecret(32)); !errors.Is(err, ErrCannotReuse) || got != nil {
				t.Errorf("second response of %s, for %s: got %x, %v, want ErrCannotReuse", name, remoteID, got, err)
			}
		}
	}
}

// TestKeyedChallenge_RefusesInput checks the arguments that no peer that
// follows the protocol gives, and that refusing them uses nothing up and fixes
// no peer, or a stranger could lock out the genuine one.
func TestKeyedChallenge_RefusesInput(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	a := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", ProveFirst)
	b := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", ProveSecond)
	challenge := bytes.Clone(b.GetChallenge())

	for _, size := range []int{0, 1, 31, 33, 1000} {
		if got, err := a.MakeResponse("m", make([]byte, size)); !errors.Is(err, ErrInvalidFormat) || got != nil {
			t.Errorf("challenge of %d bytes: got %x, %v, want ErrInvalidFormat", size, got, err)
		}
	}
	for remoteID, wantErr := range map[string]error{"": errChallengeRemoteID, "a": errChallengeOwnID} {
		if got, err := a.MakeResponse(remoteID, challenge); !errors.Is(err, wantErr) || got != nil {
			t.Errorf("MakeResponse for %q: got %x, %v, want %v", remoteID, got, err, wantErr)
		}
		if err := a.CheckResponse(remoteID, NewSecret(32)); !errors.Is(err, wantErr) {
			t.Errorf("CheckResponse of %q: got %v, want %v", remoteID, err, wantErr)
		}
	}

	// The challenge that GetChallenge returns is a copy: changing it changes
	// nothing.
	clear(b.GetChallenge())
	mustAccept(t, b, "a", mustRespond(t, a, "b", challenge))
}

// TestNewKeyedChallenge_RefusesInput checks that the constructor names what is
// missing, and returns no challenge.
func TestNewKeyedChallenge_RefusesInput(t *testing.T) {
	t.Parallel()

	good := ChallengeContext{Purpose: testPurpose, LocalID: "a", Order: ProveFirst}

	for _, tc := range []struct {
		name    string
		secret  []byte
		ctx     ChallengeContext
		wantErr error
	}{
		{"no secret", nil, good, ErrInvalidKeySize},
		{"short secret", NewSecret(32)[:31], good, ErrInvalidKeySize},
		{"cleared secret", make([]byte, 32), good, ErrZeroKey},
		{"no purpose", NewSecret(32), ChallengeContext{LocalID: "a", Order: ProveFirst}, errChallengePurpose},
		{"no local ID", NewSecret(32), ChallengeContext{Purpose: testPurpose, Order: ProveFirst}, errChallengeLocalID},
		{"no order", NewSecret(32), ChallengeContext{Purpose: testPurpose, LocalID: "a"}, errChallengeOrder},
		{"unknown order", NewSecret(32), ChallengeContext{Purpose: testPurpose, LocalID: "a", Order: 5}, errChallengeOrder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if kc, err := NewKeyedChallenge(ChallengeTypeHKDFSHA512, tc.secret, tc.ctx); !errors.Is(err, tc.wantErr) || kc != nil {
				t.Fatalf("got %v, %v, want %v", kc, err, tc.wantErr)
			}
		})
	}

	if kc, err := NewKeyedChallenge("none", NewSecret(32), good); err == nil || kc != nil {
		t.Errorf("unknown challenge type: got %v, %v, want an error", kc, err)
	}
}

// TestChallengeType_UnknownHasNoPrimitives checks that a challenge type without
// a case in primitives gets no algorithm and so no key maker. Otherwise a new
// type that misses its case would derive with the algorithm of another, and its
// vectors would pin that.
func TestChallengeType_UnknownHasNoPrimitives(t *testing.T) {
	t.Parallel()

	kmt, h := ChallengeType("unknown").primitives()
	if kmt != "" || h != "" {
		t.Errorf("an unknown type uses %q and %q, want none", kmt, h)
	}
	if _, err := newKeyMaker(kmt, NewSecret(64)); err == nil {
		t.Error("an unknown type gets a key maker")
	}
}

// TestNewKeyedChallenge_CopiesSecret checks that a challenge neither changes
// nor shares the caller's secret: a node makes a challenge for each connection
// from the secret of its network, and may clear it at any time.
func TestNewKeyedChallenge_CopiesSecret(t *testing.T) {
	t.Parallel()

	for _, ct := range allChallengeTypes {
		secret := NewSecret(32)
		before := bytes.Clone(secret)
		a := newChallengeSide(t, ct, secret, "a", ProveOnly)
		b := newChallengeSide(t, ct, secret, "b", CheckOnly)
		newChallengeSide(t, ct, secret, "c", CheckOnly).Burn()
		if !bytes.Equal(secret, before) {
			t.Errorf("%s: making and burning challenges changed the secret", ct)
		}
		clear(secret)
		mustAccept(t, b, "a", mustRespond(t, a, "b", b.GetChallenge()))
	}
}

// TestKeyedChallenge_Burn checks that a burned challenge fails every call with
// ErrBurned, whatever its state, and that its derived key is wiped. A zero
// KeyedChallenge fails alike.
func TestKeyedChallenge_Burn(t *testing.T) {
	t.Parallel()

	challenges := map[string]*KeyedChallenge{"zero": {}}
	for name, order := range map[string]ProofOrder{"first": ProveFirst, "second": ProveSecond, "prove only": ProveOnly, "check only": CheckOnly} {
		kc := newChallengeSide(t, ChallengeTypeHKDFSHA512, NewSecret(32), "a", order)
		if order == ProveFirst {
			mustRespond(t, kc, "b", NewSecret(32))
		}
		key := keyMakerMaterial(t, kc.keys)
		kc.Burn()
		kc.Burn() // A second Burn changes nothing.
		if !allZero(key) {
			t.Errorf("%s: the derived key is not cleared: %x", name, key)
		}
		challenges[name] = kc
	}

	for name, kc := range challenges {
		if challenge := kc.GetChallenge(); challenge != nil {
			t.Errorf("%s: GetChallenge returns %x, want nil", name, challenge)
		}
		if response, err := kc.MakeResponse("b", NewSecret(32)); !errors.Is(err, ErrBurned) || response != nil {
			t.Errorf("%s: MakeResponse: got %x, %v, want ErrBurned", name, response, err)
		}
		if err := kc.CheckResponse("b", NewSecret(32)); !errors.Is(err, ErrBurned) {
			t.Errorf("%s: CheckResponse: got %v, want ErrBurned", name, err)
		}
	}
}

// TestKeyedChallenge_ClearsExpectedResponse checks that CheckResponse wipes the
// response that it waits for, whether it refuses or accepts: until the peer has
// sent it, whoever reads it can claim to be the peer.
func TestKeyedChallenge_ClearsExpectedResponse(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	a := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", ProveOnly)
	b := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", CheckOnly)
	var expected [][]byte
	b.keys = keyKeepingKeyMaker{KeyMaker: b.keys, keys: &expected}

	if err := b.CheckResponse("a", NewSecret(32)); !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("wrong response: got %v, want ErrChallengeFailed", err)
	}
	mustAccept(t, b, "a", mustRespond(t, a, "b", b.GetChallenge()))
	if !allCleared(expected, 2) {
		t.Errorf("the expected responses are not cleared: %x", expected)
	}
}

// TestKeyedChallenge_Concurrent checks that of many concurrent calls, exactly
// one makes a response and one accepts one, and that Burn races none of them.
func TestKeyedChallenge_Concurrent(t *testing.T) {
	t.Parallel()

	secret := NewSecret(32)
	a := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", ProveOnly)
	b := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "b", CheckOnly)
	challenge := b.GetChallenge()
	genuine := mustRespond(t, newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "a", ProveOnly), "b", challenge)

	var made, accepted atomic.Int32
	var calls sync.WaitGroup
	for range 16 {
		calls.Go(func() {
			if response, err := a.MakeResponse("b", challenge); err == nil && bytes.Equal(response, genuine) {
				made.Add(1)
			}
		})
		calls.Go(func() {
			if err := b.CheckResponse("a", genuine); err == nil {
				accepted.Add(1)
			}
		})
	}
	calls.Wait()
	if made.Load() != 1 || accepted.Load() != 1 {
		t.Errorf("made %d responses and accepted %d, want one each", made.Load(), accepted.Load())
	}

	c := newChallengeSide(t, ChallengeTypeHKDFSHA512, secret, "c", ProveFirst)
	calls.Go(func() { _, _ = c.MakeResponse("b", challenge) })
	calls.Go(func() { _ = c.CheckResponse("b", genuine) })
	calls.Go(func() { _ = c.GetChallenge() })
	calls.Go(c.Burn)
	calls.Wait()
}
