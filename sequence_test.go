package crop

// Note: LLM-Generated.

import (
	"runtime"
	"slices"
	"sync"
	"testing"
)

func TestStrictSequenceChecker_CheckInSequence_Basic(t *testing.T) {
	t.Parallel()

	ssc := NewStrictSequenceChecker()

	// Initial highest is 0, equal (0) should be rejected.
	if ok := ssc.CheckInSequence(0); ok {
		t.Fatalf("expected seq=0 to be rejected initially")
	}

	// Strictly increasing is accepted.
	if ok := ssc.CheckInSequence(1); !ok {
		t.Fatalf("expected seq=1 to be accepted")
	}
	if ok := ssc.CheckInSequence(2); !ok {
		t.Fatalf("expected seq=2 to be accepted")
	}

	// Equal or lower are rejected.
	if ok := ssc.CheckInSequence(2); ok {
		t.Fatalf("expected duplicate seq=2 to be rejected")
	}
	if ok := ssc.CheckInSequence(1); ok {
		t.Fatalf("expected lower seq=1 to be rejected")
	}

	// Larger is accepted.
	if ok := ssc.CheckInSequence(10); !ok {
		t.Fatalf("expected seq=10 to be accepted")
	}
	if ok := ssc.CheckInSequence(9); ok {
		t.Fatalf("expected lower seq=9 to be rejected")
	}
}

// TestSequenceChecker_NextOutSequence checks that every sequence checker
// numbers outgoing messages 1, 2, 3, … without gaps or repeats, also when
// called concurrently: a repeated number would get a message rejected as a
// replay.
func TestSequenceChecker_NextOutSequence(t *testing.T) {
	t.Parallel()

	for name, newChecker := range map[string]func() SequenceChecker{
		"strict": func() SequenceChecker { return NewStrictSequenceChecker() },
		"loose":  func() SequenceChecker { return NewLooseSequenceChecker() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Sequential.
			sc := newChecker()
			for want := uint64(1); want <= 2; want++ {
				if got := sc.NextOutSequence(); got != want {
					t.Fatalf("sequential NextOutSequence got=%d want=%d", got, want)
				}
			}

			// Concurrent: n calls spread over the workers return exactly 1..n.
			const n = 2000
			sc = newChecker()
			out := make([]uint64, 0, n)
			var mu sync.Mutex
			var wg sync.WaitGroup
			workers := runtime.GOMAXPROCS(0)
			for w := range workers {
				count := n / workers
				if w == workers-1 {
					count += n % workers // The last worker takes the remainder.
				}
				wg.Go(func() {
					for range count {
						seq := sc.NextOutSequence()
						mu.Lock()
						out = append(out, seq)
						mu.Unlock()
					}
				})
			}
			wg.Wait()

			if len(out) != n {
				t.Fatalf("collected %d sequence numbers, want %d", len(out), n)
			}
			slices.Sort(out)
			for i, seq := range out {
				if want := uint64(i + 1); seq != want {
					t.Fatalf("out[%d]=%d want=%d", i, seq, want)
				}
			}
		})
	}
}

func TestLooseSequenceChecker_CheckInSequence_Basic(t *testing.T) {
	t.Parallel()

	lsc := NewLooseSequenceChecker()

	// Highest starts at 0; equal (0) is rejected.
	if ok := lsc.CheckInSequence(0); ok {
		t.Fatalf("expected initial seq=0 to be rejected")
	}

	// First higher value accepted.
	if ok := lsc.CheckInSequence(2); !ok {
		t.Fatalf("expected seq=2 to be accepted")
	}
	// Equal to highest rejected.
	if ok := lsc.CheckInSequence(2); ok {
		t.Fatalf("expected duplicate highest seq=2 to be rejected")
	}
	// Lower, within window, is accepted once.
	if ok := lsc.CheckInSequence(1); !ok {
		t.Fatalf("expected late seq=1 to be accepted within window")
	}
	// Same lower value again is duplicate.
	if ok := lsc.CheckInSequence(1); ok {
		t.Fatalf("expected duplicate late seq=1 to be rejected")
	}
	// The initial highest (0) stays rejected.
	if ok := lsc.CheckInSequence(0); ok {
		t.Fatalf("expected seq=0 to be rejected")
	}

	// New higher increases highest.
	if ok := lsc.CheckInSequence(3); !ok {
		t.Fatalf("expected seq=3 to be accepted")
	}
	// Same highest rejected.
	if ok := lsc.CheckInSequence(3); ok {
		t.Fatalf("expected duplicate highest seq=3 to be rejected")
	}
}

// TestLooseSequenceChecker_RejectsReplayOfPreviousHighest checks that a sequence
// number that was the highest one stays rejected after a higher one arrives,
// for every jump size in and beyond the window.
func TestLooseSequenceChecker_RejectsReplayOfPreviousHighest(t *testing.T) {
	t.Parallel()

	for _, jump := range []uint64{1, 2, 63, 64, 65, 1000} {
		lsc := NewLooseSequenceChecker()
		if !lsc.CheckInSequence(1) || !lsc.CheckInSequence(1+jump) {
			t.Fatalf("jump %d: expected seq=1 and seq=%d to be accepted", jump, 1+jump)
		}
		if lsc.CheckInSequence(1) {
			t.Fatalf("jump %d: expected replay of previous highest seq=1 to be rejected", jump)
		}
		// Sequence numbers in between were never received.
		if jump >= 2 && jump <= 64 && !lsc.CheckInSequence(2) {
			t.Fatalf("jump %d: expected late seq=2 to be accepted", jump)
		}
	}

	// Every sequence number in a shuffled stream is accepted exactly once.
	lsc := NewLooseSequenceChecker()
	for _, n := range []uint64{5, 3, 9, 4, 1, 8, 2, 7, 6, 10} {
		if !lsc.CheckInSequence(n) {
			t.Fatalf("expected first seq=%d to be accepted", n)
		}
	}
	for n := range uint64(11) {
		if lsc.CheckInSequence(n) {
			t.Fatalf("expected replayed seq=%d to be rejected", n)
		}
	}
}

func TestLooseSequenceChecker_AcceptsLateWithinWindowAndRejectsBeyond(t *testing.T) {
	t.Parallel()

	lsc := NewLooseSequenceChecker()

	// Jump highest forward a lot; this also resets bitmap effectively via shift.
	if ok := lsc.CheckInSequence(100); !ok {
		t.Fatalf("expected seq=100 to be accepted")
	}

	// Within window (diff == 64) should be accepted.
	if ok := lsc.CheckInSequence(36); !ok { // 100 - 36 = 64
		t.Fatalf("expected seq=36 (diff=64) to be accepted")
	}
	// Duplicate of within-window value should be rejected.
	if ok := lsc.CheckInSequence(36); ok {
		t.Fatalf("expected duplicate seq=36 to be rejected")
	}

	// Just outside window (diff == 65) should be rejected.
	if ok := lsc.CheckInSequence(35); ok { // 100 - 35 = 65
		t.Fatalf("expected seq=35 (diff=65) to be rejected")
	}
}

func TestLooseSequenceChecker_OutOfOrderSeriesWithinWindow(t *testing.T) {
	t.Parallel()

	lsc := NewLooseSequenceChecker()

	// Set a baseline highest
	if ok := lsc.CheckInSequence(10); !ok {
		t.Fatalf("expected seq=10 to be accepted")
	}

	// Accept a series of out-of-order messages within the 64-element window.
	accepts := []uint64{9, 8, 7, 6, 5, 4, 3, 2, 1}
	for _, n := range accepts {
		if ok := lsc.CheckInSequence(n); !ok {
			t.Fatalf("expected late seq=%d to be accepted", n)
		}
		// Duplicate immediately after should be rejected
		if ok := lsc.CheckInSequence(n); ok {
			t.Fatalf("expected duplicate late seq=%d to be rejected", n)
		}
	}

	// New highest values keep being accepted.
	if ok := lsc.CheckInSequence(11); !ok {
		t.Fatalf("expected seq=11 to be accepted")
	}
	if ok := lsc.CheckInSequence(12); !ok {
		t.Fatalf("expected seq=12 to be accepted")
	}
	// Equal (12) rejected
	if ok := lsc.CheckInSequence(12); ok {
		t.Fatalf("expected duplicate highest seq=12 to be rejected")
	}
}

// FuzzLooseSequenceChecker checks LooseSequenceChecker against a reference
// model that keeps every accepted sequence number: a number is accepted if it
// is higher than all before it, or if it is at most 64 below the highest and
// was not accepted before. Each input byte picks the next sequence number
// as an offset from -128 to 127 from the highest, so that the fuzzer
// explores both sides of the window edge and jumps past the whole window.
func FuzzLooseSequenceChecker(f *testing.F) {
	f.Add([]byte{0x81, 0x82, 0x83})       // +1, +2, +3.
	f.Add([]byte{0xFF, 0xFF, 0x40, 0x3F}) // +127, +127, then -64 and -65.
	f.Add([]byte{0xFF, 0x00, 0x7F, 0x80}) // +127, then -128, -1, 0.

	f.Fuzz(func(t *testing.T, offsets []byte) {
		lsc := NewLooseSequenceChecker()
		// The checker starts at 0 as its highest number, so 0 is never accepted.
		accepted := map[uint64]bool{0: true}
		var highest uint64

		for i, offset := range offsets {
			seq := uint64(max(int64(highest)+int64(offset)-128, 0))
			want := seq > highest || (highest-seq <= 64 && !accepted[seq])
			if got := lsc.CheckInSequence(seq); got != want {
				t.Fatalf("step %d: CheckInSequence(%d) = %v, want %v (highest %d)", i, seq, got, want, highest)
			}
			if want {
				accepted[seq] = true
				highest = max(highest, seq)
			}
		}
	})
}
