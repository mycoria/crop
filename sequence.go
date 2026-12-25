package crop

import (
	"errors"
	"sync"
	"sync/atomic"
)

// SequenceChecker checks sequence numbers and mitigates replay attacks. It
// numbers the messages to one peer and records the numbers received from it.
//
// Give the two keys of a [MsgAuthCodeHandler] one checker, use it for nothing
// else, and keep it for as long as the keys are in use:
//
//   - With a new checker, a handler with the same keys accepts old messages
//     again. A crop key maker refuses to key a second handler with the same
//     keys (see [NewAuthCodeHandlerFromKeyMaker]); nothing refuses one made
//     from the keys themselves, or from a key maker made again. crop's
//     checkers keep their state in memory only, so a program that restarts
//     needs new keys.
//   - A checker that handlers for several peers share takes the numbers of one
//     peer for replays of another's, and rejects genuine messages.
type SequenceChecker interface {
	// NextOutSequence returns the next sequence number for an outgoing message.
	NextOutSequence() uint64

	// CheckInSequence checks the sequence number of an incoming message.
	// It returns whether the sequence number is okay and the message may be accepted.
	// Call it only once the message is authenticated, as a [MsgAuthCodeHandler]
	// does: it records every number it accepts, so a forged high number would
	// make it reject the genuine messages that follow.
	CheckInSequence(n uint64) (ok bool)
}

// errMissingSequenceChecker is returned for no sequence checker (see
// missingSequenceChecker).
var errMissingSequenceChecker = errors.New("missing sequence checker")

// missingSequenceChecker returns whether sc is no sequence checker: a nil
// SequenceChecker, or a nil pointer of one of crop's sequence checkers, which
// makes a SequenceChecker that is not nil and whose methods panic, on the
// first message of a handler that was made with it. A nil pointer of another
// package's type passes, as crop cannot know what its methods do.
func missingSequenceChecker(sc SequenceChecker) bool {
	switch sc := sc.(type) {
	case nil:
		return true
	case *StrictSequenceChecker:
		return sc == nil
	case *LooseSequenceChecker:
		return sc == nil
	default:
		return false
	}
}

// StrictSequenceChecker only allows sequence numbers higher than the highest
// previously received sequence number.
// Note: Using this on message without guaranteed delivery order will result in lost messages.
// Note: Does not roll over and will stop accepting sequence numbers after 2⁶⁴ messages.
type StrictSequenceChecker struct {
	inLock sync.Mutex
	inSeq  uint64

	outSeq atomic.Uint64
}

// NewStrictSequenceChecker returns a new StrictSequenceChecker.
func NewStrictSequenceChecker() *StrictSequenceChecker {
	return &StrictSequenceChecker{}
}

// NextOutSequence returns the next sequence number for an outgoing message.
func (ssc *StrictSequenceChecker) NextOutSequence() uint64 {
	return ssc.outSeq.Add(1)
}

// CheckInSequence checks the sequence number of an incoming message.
// It returns whether the sequence number is okay and the message may be accepted.
// Call it only once the message is authenticated; see [SequenceChecker].
func (ssc *StrictSequenceChecker) CheckInSequence(n uint64) (ok bool) {
	ssc.inLock.Lock()
	defer ssc.inLock.Unlock()

	// Check if sequence is equal or smaller than the current sequence.
	if n <= ssc.inSeq {
		return false
	}

	// Save new sequence number.
	ssc.inSeq = n
	return true
}

// LooseSequenceChecker allows some reordering of sequence numbers, up to 64 messages.
// Note: Does not roll over and will stop accepting sequence numbers after 2⁶⁴ messages.
type LooseSequenceChecker struct {
	inLock    sync.Mutex
	inBitMap  uint64
	inHighest uint64

	outSeq atomic.Uint64
}

const fullBitMap = 0xFFFF_FFFF_FFFF_FFFF

// looseSequenceWindow is how far behind the highest sequence number a
// LooseSequenceChecker accepts a message: the bits of its view bitmap.
const looseSequenceWindow = 64

// NewLooseSequenceChecker returns a new LooseSequenceChecker.
func NewLooseSequenceChecker() *LooseSequenceChecker {
	return &LooseSequenceChecker{
		// Start with a full bitmap, as if every number before the first had
		// been received. No check reads these bits: they stand for numbers
		// below 0, and the first number accepted marks 0, the highest until
		// then, as received. They only keep the start on the safe side.
		inBitMap: fullBitMap,
	}
}

// NextOutSequence returns the next sequence number for an outgoing message.
func (lsc *LooseSequenceChecker) NextOutSequence() uint64 {
	return lsc.outSeq.Add(1)
}

// CheckInSequence checks the sequence number of an incoming message.
// It returns whether the sequence number is okay and the message may be accepted.
// Call it only once the message is authenticated; see [SequenceChecker].
func (lsc *LooseSequenceChecker) CheckInSequence(seqNum uint64) (ok bool) {
	lsc.inLock.Lock()
	defer lsc.inLock.Unlock()

	switch {
	case seqNum == lsc.inHighest:
		// This is the same as the highest sequence number we already received.
		// Must be a duplicate.
		return false

	case seqNum > lsc.inHighest:
		// The received sequence number is higher than the previous highest sequence number.
		// Shift the view bitmap by the difference and mark the previous highest sequence
		// number, which is now at position diff-1, as received.
		// Shifts of 64 or more clear the bitmap, as the whole previous view is out of range.
		diff := seqNum - lsc.inHighest
		lsc.inBitMap = lsc.inBitMap<<diff | 1<<(diff-1)
		// Update highest value
		lsc.inHighest = seqNum
		return true

	case seqNum < lsc.inHighest:
		// The received sequence number is lower the previous highest sequence number.
		// This means this is either a duplicate or late message.
		// Check the view bitmap.
		diff := lsc.inHighest - seqNum
		// Return if the position would be out of view of the bitmap.
		if diff > looseSequenceWindow {
			return false
		}
		// Calculate position in view bitmap.
		var bitMapPosition uint64 = 1 << (diff - 1)
		// Check if received flag is set in view bitmap.
		if lsc.inBitMap&bitMapPosition > 0 {
			// Received flag is set, this must be a duplicate.
			return false
		}
		// Otherwise, set the received flag.
		lsc.inBitMap |= bitMapPosition
		return true
	}

	// In case something goes wrong, don't accept the message.
	return false
}
