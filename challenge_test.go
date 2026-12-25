package crop

// Note: LLM-Generated.

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestChallengeType_IsValid(t *testing.T) {
	t.Parallel()

	if !ChallengeTypeContextHashBLAKE3.IsValid() {
		t.Fatalf("expected ChallengeTypeContextHashBLAKE3 to be valid")
	}
	if !ChallengeTypeContextHashBl3.IsValid() {
		t.Fatalf("expected the deprecated ChallengeTypeContextHashBl3 to be valid")
	}
	if ChallengeType("nope").IsValid() {
		t.Fatalf("expected unknown challenge type to be invalid")
	}
}

// TestHashedContextChallenge_OldBLAKE3NameInteroperates checks that the
// deprecated name of the BLAKE3 challenge, which ClassicV1 keeps, and its
// current name are one algorithm: a challenge under either name accepts the
// responses made under the other, so that peers can switch names one at a
// time. Type returns the name a challenge was made with.
func TestHashedContextChallenge_OldBLAKE3NameInteroperates(t *testing.T) {
	t.Parallel()

	for _, names := range [][2]ChallengeType{
		{ChallengeTypeContextHashBl3, ChallengeTypeContextHashBLAKE3},
		{ChallengeTypeContextHashBLAKE3, ChallengeTypeContextHashBl3},
	} {
		requester, err := NewChallenge(names[0], "auth", "alice", "bob")
		if err != nil {
			t.Fatal(err)
		}
		responder, err := NewChallenge(names[1], "auth", "bob", "alice")
		if err != nil {
			t.Fatal(err)
		}
		response, err := responder.MakeResponse(requester.GetChallenge())
		if err != nil {
			t.Fatal(err)
		}
		if err := requester.CheckResponse(response); err != nil {
			t.Fatalf("%s rejects a response made under %s: %v", names[0], names[1], err)
		}
		if requester.Type() != names[0] || responder.Type() != names[1] {
			t.Fatalf("Type() = %s and %s, want %s and %s", requester.Type(), responder.Type(), names[0], names[1])
		}
	}
}

func TestNewChallenge_InvalidType(t *testing.T) {
	t.Parallel()

	ch, err := NewChallenge(ChallengeType("invalid"), "p", "req", "res")
	if err == nil {
		t.Fatalf("expected error for invalid challenge type")
	}
	if ch != nil {
		t.Fatalf("expected nil Challenge on invalid type")
	}
}

func TestHashedContextChallenge_BasicFlow_Succeeds(t *testing.T) {
	t.Parallel()

	const (
		purpose = "auth"
		reqCtx  = "alice"
		resCtx  = "bob"
	)

	// Requester constructs challenge
	reqCh, err := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, reqCtx, resCtx)
	if err != nil {
		t.Fatalf("NewChallenge requester: %v", err)
	}
	hReq, ok := reqCh.(*HashedContextChallenge)
	if !ok {
		t.Fatalf("challenge is not *HashedContextChallenge")
	}
	if hReq.hash != BLAKE3 {
		t.Fatalf("hash = %v, want BLAKE3", hReq.hash)
	}
	chal := hReq.GetChallenge()
	if len(chal) != 32 {
		t.Fatalf("GetChallenge len=%d, want 32", len(chal))
	}

	// Responder constructs with SWAPPED roles (this is required by the protocol)
	resCh, err := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, resCtx, reqCtx)
	if err != nil {
		t.Fatalf("NewChallenge responder(swapped): %v", err)
	}
	hRes := resCh.(*HashedContextChallenge)

	// Responder makes response to requester's challenge
	resp, err := hRes.MakeResponse(chal)
	if err != nil {
		t.Fatalf("MakeResponse error: %v", err)
	}
	if len(resp) == 0 {
		t.Fatalf("expected non-empty response")
	}

	// Requester checks the response
	if err := hReq.CheckResponse(resp); err != nil {
		t.Fatalf("CheckResponse failed: %v", err)
	}
}

func TestHashedContextChallenge_BadResponse_Fails(t *testing.T) {
	t.Parallel()

	// Build proper requester/responder pair
	reqCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, "p", "req", "res")
	hReq := reqCh.(*HashedContextChallenge)
	resCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, "p", "res", "req")
	hRes := resCh.(*HashedContextChallenge)

	chal := hReq.GetChallenge()

	// Make a valid response, then corrupt it.
	resp, err := hRes.MakeResponse(chal)
	if err != nil {
		t.Fatalf("MakeResponse: %v", err)
	}
	respBad := append([]byte(nil), resp...)
	respBad[0] ^= 0xFF

	err = hReq.CheckResponse(respBad)
	if err == nil {
		t.Fatalf("expected error for corrupted response")
	}
	if !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("expected ErrChallengeFailed, got %v", err)
	}
}

func TestHashedContextChallenge_WrongChallengeBytes_Fails(t *testing.T) {
	t.Parallel()

	const (
		purpose = "file-transfer"
		reqCtx  = "carol"
		resCtx  = "dave"
	)

	// Proper requester/responder pair (responder has swapped roles)
	reqCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, reqCtx, resCtx)
	hReq := reqCh.(*HashedContextChallenge)
	resCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, resCtx, reqCtx)
	hRes := resCh.(*HashedContextChallenge)

	chal := hReq.GetChallenge()

	// Use a wrong challenge (one bit flipped)
	wrong := append([]byte(nil), chal...)
	wrong[len(wrong)-1] ^= 0x80

	respWrong, err := hRes.MakeResponse(wrong)
	if err != nil {
		t.Fatalf("MakeResponse wrong: %v", err)
	}

	if err := hReq.CheckResponse(respWrong); err == nil {
		t.Fatalf("expected CheckResponse to fail with wrong challenge bytes")
	} else if !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("expected ErrChallengeFailed, got %v", err)
	}
}

func TestHashedContextChallenge_RolesMustBeSwappedForSuccess(t *testing.T) {
	t.Parallel()

	const (
		purpose = "session"
		reqCtx  = "initiator"
		resCtx  = "responder"
	)

	// Requester's challenge object
	reqCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, reqCtx, resCtx)
	hReq := reqCh.(*HashedContextChallenge)

	// Responder mistakenly uses the SAME roles (not swapped) -> should FAIL
	resChBad, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, reqCtx, resCtx)
	hResBad := resChBad.(*HashedContextChallenge)

	respBad, _ := hResBad.MakeResponse(hReq.GetChallenge())
	if err := hReq.CheckResponse(respBad); err == nil {
		t.Fatalf("expected CheckResponse to fail when responder does not swap roles")
	}

	// Responder uses swapped roles -> should SUCCEED
	resChGood, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, resCtx, reqCtx)
	hResGood := resChGood.(*HashedContextChallenge)

	respGood, _ := hResGood.MakeResponse(hReq.GetChallenge())
	if err := hReq.CheckResponse(respGood); err != nil {
		t.Fatalf("expected CheckResponse to succeed when roles are swapped: %v", err)
	}
}

func TestHashedContextChallenge_ResponseVariesWithInputs(t *testing.T) {
	t.Parallel()

	basePurpose := "purpose"
	baseReq := "req"
	baseRes := "res"

	// Base pair
	reqBase, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, basePurpose, baseReq, baseRes)
	hReq := reqBase.(*HashedContextChallenge)
	resBase, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, basePurpose, baseRes, baseReq)
	hRes := resBase.(*HashedContextChallenge)

	baseChal := hReq.GetChallenge()
	baseResp, _ := hRes.MakeResponse(baseChal)

	// Change purpose
	resP, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, basePurpose+"-x", baseRes, baseReq)
	rP, _ := resP.(*HashedContextChallenge).MakeResponse(baseChal)

	// Change requester (and thus responder in the swapped pair)
	resR, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, basePurpose, baseRes, baseReq+"-x")
	rR, _ := resR.(*HashedContextChallenge).MakeResponse(baseChal)

	// Change responder (and thus requester in the swapped pair)
	resS, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, basePurpose, baseRes+"-x", baseReq)
	rS, _ := resS.(*HashedContextChallenge).MakeResponse(baseChal)

	// Change challenge input
	diffChal := append([]byte(nil), baseChal...)
	diffChal[0] ^= 1
	rC, _ := hRes.MakeResponse(diffChal)

	if bytes.Equal(baseResp, rP) {
		t.Fatalf("expected response to differ when purpose changes")
	}
	if bytes.Equal(baseResp, rR) {
		t.Fatalf("expected response to differ when requester context changes")
	}
	if bytes.Equal(baseResp, rS) {
		t.Fatalf("expected response to differ when responder context changes")
	}
	if bytes.Equal(baseResp, rC) {
		t.Fatalf("expected response to differ when challenge input changes")
	}
}

func TestHashedContextChallenge_ResponseMatchesIndependentComputation(t *testing.T) {
	t.Parallel()

	const (
		purpose = "independent-check"
		reqCtx  = "left"
		resCtx  = "right"
	)

	// Requester and swapped responder
	reqCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, reqCtx, resCtx)
	hReq := reqCh.(*HashedContextChallenge)
	resCh, _ := NewChallenge(ChallengeTypeContextHashBLAKE3, purpose, resCtx, reqCtx)
	hRes := resCh.(*HashedContextChallenge)

	chal := hReq.GetChallenge()

	// Response produced by responder
	resp1, err := hRes.MakeResponse(chal)
	if err != nil {
		t.Fatalf("MakeResponse: %v", err)
	}

	// Independent recomputation matching the requester's expected order:
	// fixed string, purpose, requester, responder, challenge.
	vh := NewValueHasher(BLAKE3.New())
	vh.AddString("hashed context challenge")
	vh.AddString(purpose)
	vh.AddString(reqCtx)
	vh.AddString(resCtx)
	vh.Add(chal)
	resp2 := vh.Sum(nil)

	if !bytes.Equal(resp1, resp2) {
		t.Fatalf("independent computation mismatch\n got: %x\nwant: %x", resp1, resp2)
	}

	// Ensure CheckResponse accepts the response.
	if err := hReq.CheckResponse(resp1); err != nil {
		t.Fatalf("CheckResponse failed for valid response: %v", err)
	}
}

func TestHashedContextChallenge_TypeAndChallengeSize(t *testing.T) {
	t.Parallel()

	c, err := NewChallenge(ChallengeTypeContextHashBLAKE3, "purpose", "a", "b")
	if err != nil {
		t.Fatalf("NewChallenge error: %v", err)
	}
	if c.Type() != ChallengeTypeContextHashBLAKE3 {
		t.Fatalf("Type() = %q, want %q", c.Type(), ChallengeTypeContextHashBLAKE3)
	}
	if got := len(c.GetChallenge()); got != 32 {
		t.Fatalf("challenge size = %d, want 32", got)
	}
}

// TestHashedContextChallenge_SingleUse checks that a challenge accepts only
// one response, so that an eavesdropped response cannot be replayed, and that
// mutating the slice returned by GetChallenge does not change the challenge.
func TestHashedContextChallenge_SingleUse(t *testing.T) {
	t.Parallel()

	reqCh, err := NewChallenge(ChallengeTypeContextHashBLAKE3, "auth", "alice", "bob")
	if err != nil {
		t.Fatalf("NewChallenge requester: %v", err)
	}
	resCh, err := NewChallenge(ChallengeTypeContextHashBLAKE3, "auth", "bob", "alice")
	if err != nil {
		t.Fatalf("NewChallenge responder: %v", err)
	}

	// Mutating a returned challenge must not change the challenge itself.
	chal := reqCh.GetChallenge()
	clear(reqCh.GetChallenge())
	if got := reqCh.GetChallenge(); !bytes.Equal(got, chal) {
		t.Fatalf("mutating a returned challenge changed the challenge\nbefore: %x\n after: %x", chal, got)
	}

	resp, err := resCh.MakeResponse(chal)
	if err != nil {
		t.Fatalf("MakeResponse error: %v", err)
	}

	// A wrong response does not use up the challenge.
	if err := reqCh.CheckResponse([]byte("wrong")); !errors.Is(err, ErrChallengeFailed) {
		t.Fatalf("CheckResponse(wrong): expected ErrChallengeFailed, got %v", err)
	}
	if err := reqCh.CheckResponse(resp); err != nil {
		t.Fatalf("CheckResponse failed: %v", err)
	}
	// A replay of the valid response is rejected.
	if err := reqCh.CheckResponse(resp); !errors.Is(err, ErrCannotReuse) {
		t.Fatalf("replayed response: expected ErrCannotReuse, got %v", err)
	}
}

// TestHashedContextChallenge_ZeroValue checks that a zero
// HashedContextChallenge returns errors instead of panicking, and accepts no
// response: its challenge, purpose and contexts are empty, so anyone can make
// the response that a hash of them gives. The responses are checked in order
// on one challenge.
func TestHashedContextChallenge_ZeroValue(t *testing.T) {
	t.Parallel()

	var hcc HashedContextChallenge
	if hcc.Type() != "" {
		t.Errorf("Type = %q, want none", hcc.Type())
	}
	if challenge := hcc.GetChallenge(); len(challenge) != 0 {
		t.Errorf("GetChallenge = %x, want none", challenge)
	}
	if _, err := hcc.MakeResponse(make([]byte, 32)); !errors.Is(err, errChallengeNotMade) {
		t.Errorf("MakeResponse = %v, want errChallengeNotMade", err)
	}

	// What an attacker would send: nothing, and for each hash zeros of its
	// size and the response to an empty challenge with an empty purpose and
	// empty contexts.
	hashes := []Hash{BLAKE3, SHA512}
	responses := make([][]byte, 0, 2+2*len(hashes))
	responses = append(responses, nil, []byte{})
	for _, h := range hashes {
		vh := NewValueHasher(h.New())
		vh.AddString("hashed context challenge")
		vh.AddString("")
		vh.AddString("")
		vh.AddString("")
		vh.Add(nil)
		responses = append(responses, make([]byte, h.New().Size()), vh.Sum(nil))
	}
	for _, response := range responses {
		if err := hcc.CheckResponse(response); !errors.Is(err, errChallengeNotMade) {
			t.Errorf("CheckResponse(%x) = %v, want errChallengeNotMade", response, err)
		}
	}
}

// TestNewChallenge_RejectsEqualContexts checks that the contexts must differ, as
// the response to a challenge with equal contexts is the one its creator
// expects, so it can be answered by sending it back to its creator.
func TestNewChallenge_RejectsEqualContexts(t *testing.T) {
	t.Parallel()

	for _, ctx := range []string{"", "alice"} {
		if c, err := NewChallenge(ChallengeTypeContextHashBLAKE3, "secret purpose", ctx, ctx); err == nil || c != nil {
			t.Fatalf("NewChallenge with equal contexts %q = %v, %v; want nil, error", ctx, c, err)
		}
	}
}

// TestHashedContextChallenge_AllTypes checks the flow of every challenge type:
// the response has the size of the type's hash, a wrong response fails without
// using up the challenge, and the right one is accepted once.
func TestHashedContextChallenge_AllTypes(t *testing.T) {
	t.Parallel()

	for _, v := range allChallengeTypes {
		t.Run(string(v.ct), func(t *testing.T) {
			t.Parallel()

			if !v.ct.IsValid() {
				t.Fatalf("IsValid() = false")
			}
			requester, responder := newChallengePair(t, v.ct)
			if requester.Type() != v.ct {
				t.Fatalf("Type() = %q", requester.Type())
			}
			if got := len(requester.GetChallenge()); got != 32 {
				t.Fatalf("challenge is %d bytes, want 32", got)
			}

			response, err := responder.MakeResponse(requester.GetChallenge())
			if err != nil {
				t.Fatalf("MakeResponse: %v", err)
			}
			if len(response) != v.responseSize {
				t.Fatalf("response is %d bytes, want %d", len(response), v.responseSize)
			}

			wrong := bytes.Clone(response)
			wrong[len(wrong)-1] ^= 1
			if err := requester.CheckResponse(wrong); !errors.Is(err, ErrChallengeFailed) {
				t.Fatalf("CheckResponse(wrong) = %v, want ErrChallengeFailed", err)
			}
			if err := requester.CheckResponse(response); err != nil {
				t.Fatalf("CheckResponse: %v", err)
			}
			if err := requester.CheckResponse(response); !errors.Is(err, ErrCannotReuse) {
				t.Fatalf("replayed response: %v, want ErrCannotReuse", err)
			}
		})
	}
}

// TestHashedContextChallenge_ConcurrentResponses checks that a challenge
// accepts exactly one of many concurrent copies of the right response, and
// rejects the others with ErrCannotReuse. Run with -race.
func TestHashedContextChallenge_ConcurrentResponses(t *testing.T) {
	t.Parallel()

	for _, v := range allChallengeTypes {
		t.Run(string(v.ct), func(t *testing.T) {
			t.Parallel()

			requester, responder := newChallengePair(t, v.ct)
			response, err := responder.MakeResponse(requester.GetChallenge())
			if err != nil {
				t.Fatalf("MakeResponse: %v", err)
			}

			var accepted atomic.Int32
			var wg sync.WaitGroup
			for range 32 {
				wg.Go(func() {
					switch err := requester.CheckResponse(response); {
					case err == nil:
						accepted.Add(1)
					case !errors.Is(err, ErrCannotReuse):
						t.Errorf("CheckResponse: %v, want nil or ErrCannotReuse", err)
					}
				})
			}
			wg.Wait()
			if n := accepted.Load(); n != 1 {
				t.Fatalf("%d responses accepted, want exactly 1", n)
			}
		})
	}
}
