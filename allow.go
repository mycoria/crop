package crop

import (
	"fmt"
	"sync"
)

// Algorithm is an algorithm of one of crop's families: a value of
// KeyExchangeType, KeyMakerType, KeyPairType, ChallengeType, MsgAuthCodeType
// or CipherType. The allow list functions accept values of these types
// only, and reject anything else that implements Algorithm, such as a pointer
// to one of them.
type Algorithm interface {
	String() string
	IsValid() bool
	// algorithmFamily names the family, so that names repeated across
	// families stay apart: "BLAKE3" is a key maker and a MAC.
	algorithmFamily() string
}

func (KeyExchangeType) algorithmFamily() string { return "key exchange" }
func (KeyMakerType) algorithmFamily() string    { return "key maker" }
func (KeyPairType) algorithmFamily() string     { return "key pair" }
func (ChallengeType) algorithmFamily() string   { return "challenge" }
func (MsgAuthCodeType) algorithmFamily() string { return "MAC" }
func (CipherType) algorithmFamily() string      { return "cipher" }

// allowedKey identifies an algorithm in the allow list by its family and
// name. The list keys on these strings rather than on the Algorithm values
// callers pass, which may not even be hashable.
type allowedKey struct {
	family, name string
}

// keyOf returns the allow list key of an algorithm of one of the algorithm
// types.
// The two names of the BLAKE3 challenge share a key, as they are one
// algorithm.
func keyOf(alg Algorithm) allowedKey {
	if alg == ChallengeTypeContextHashBl3 {
		alg = ChallengeTypeContextHashBLAKE3
	}
	return allowedKey{family: alg.algorithmFamily(), name: alg.String()}
}

// allowed is the process-wide allow list. It starts as the algorithms of
// DefaultAllowedSuites.
var allowed = struct {
	lock       sync.RWMutex
	algorithms map[allowedKey]struct{}
}{algorithms: allowedSet(suiteKeys(DefaultAllowedSuites()))}

// DefaultAllowedSuites returns the suites whose algorithms crop allows until
// the program, or a package it imports, changes the allow list with one of the
// Set or Add functions: LiteV1 and SolidV1. By default, crop thus accepts only
// post-quantum hybrid key exchanges and signatures. New releases may add new
// suite versions to the list. It returns a new slice on every call.
func DefaultAllowedSuites() []Suite {
	return []Suite{LiteV1, SolidV1}
}

// SetAllowedSuites replaces the allow list with the algorithms of the given
// suites. It replaces the whole list, including algorithms allowed with
// SetAllowedAlgorithms or AddAllowedAlgorithms; use AddAllowedAlgorithms
// afterwards to allow more. Without suites, it allows nothing. It returns an
// error for a suite with an invalid algorithm, such as the zero Suite, and then
// leaves the list unchanged.
//
// The allow list is process-wide, and safe for concurrent use. Call
// SetAllowedSuites from main, before crop is used: it replaces what packages
// added in their init functions. Objects made before a change keep working;
// every constructor and loader of a key exchange, key maker, key pair, MAC
// handler, challenge or cipher returns ErrNotAllowed for an algorithm that the
// list does not allow. Hash and ValueHasher are not on the list.
func SetAllowedSuites(suites ...Suite) error {
	if err := validateSuites(suites); err != nil {
		return err
	}
	allow(suiteKeys(suites), true)
	return nil
}

// AddAllowedSuites adds the algorithms of the given suites to the allow list.
// It returns an error for a suite with an invalid algorithm, such as the zero
// Suite, and then leaves the list unchanged.
//
// A package that needs algorithms beyond the default list calls it from an
// init function, which runs in test binaries too:
//
//	func init() {
//		if err := crop.AddAllowedSuites(crop.ClassicV1); err != nil {
//			panic(err)
//		}
//	}
//
// Go initialises a package's variables before it runs the package's init
// functions, so a package-level variable that makes such an object fails;
// make it in init, after this call, or when it is first needed.
//
// The allow list is process-wide, and safe for concurrent use (see
// SetAllowedSuites).
func AddAllowedSuites(suites ...Suite) error {
	if err := validateSuites(suites); err != nil {
		return err
	}
	allow(suiteKeys(suites), false)
	return nil
}

// SetAllowedAlgorithms replaces the allow list with the given algorithms. It
// replaces the whole list, including the algorithms of suites allowed with
// SetAllowedSuites or AddAllowedSuites; use AddAllowedAlgorithms after
// SetAllowedSuites to combine both. Without algorithms, it allows nothing. It
// returns an error for an algorithm that crop does not know, or that is not a
// value of one of the algorithm types (see Algorithm), and then leaves the
// list unchanged.
//
// The allow list is process-wide, and safe for concurrent use (see
// SetAllowedSuites).
func SetAllowedAlgorithms(algorithms ...Algorithm) error {
	if err := validateAlgorithms(algorithms); err != nil {
		return err
	}
	allow(algorithmKeys(algorithms), true)
	return nil
}

// AddAllowedAlgorithms adds the given algorithms to the allow list, e.g. an
// algorithm that is in no suite, such as MsgAuthCodeTypeBLAKE3. It returns an
// error for an algorithm that crop does not know, or that is not a value of
// one of the algorithm types (see Algorithm), and then leaves the list
// unchanged.
//
// The allow list is process-wide, and safe for concurrent use (see
// SetAllowedSuites and AddAllowedSuites).
func AddAllowedAlgorithms(algorithms ...Algorithm) error {
	if err := validateAlgorithms(algorithms); err != nil {
		return err
	}
	allow(algorithmKeys(algorithms), false)
	return nil
}

// checkAllowed returns ErrNotAllowed, naming the algorithm, unless the allow
// list allows it. Constructors and loaders call it after they checked that
// the algorithm's name is valid, so that unknown names keep their errors.
func checkAllowed(alg Algorithm) error {
	allowed.lock.RLock()
	_, ok := allowed.algorithms[keyOf(alg)]
	allowed.lock.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s %s", ErrNotAllowed, alg.algorithmFamily(), alg)
	}
	return nil
}

// allow replaces the allow list with keys, or adds keys to it.
func allow(keys []allowedKey, replace bool) {
	allowed.lock.Lock()
	defer allowed.lock.Unlock()

	if replace {
		allowed.algorithms = allowedSet(keys)
		return
	}
	for _, key := range keys {
		allowed.algorithms[key] = struct{}{}
	}
}

// allowedSet returns a new allow list holding keys.
func allowedSet(keys []allowedKey) map[allowedKey]struct{} {
	set := make(map[allowedKey]struct{}, len(keys))
	for _, key := range keys {
		set[key] = struct{}{}
	}
	return set
}

// validateAlgorithms returns an error unless every algorithm is a valid value
// of one of the algorithm types.
func validateAlgorithms(algorithms []Algorithm) error {
	for _, alg := range algorithms {
		// Accept only the value types: a pointer to one, or a struct
		// embedding Algorithm, implements Algorithm too, but its methods may
		// panic on nil.
		switch alg.(type) {
		case KeyExchangeType, KeyMakerType, KeyPairType, ChallengeType, MsgAuthCodeType, CipherType:
		default:
			return fmt.Errorf("not an algorithm type: %T", alg)
		}
		if !alg.IsValid() {
			if _, ok := alg.(KeyPairType); ok {
				return fmt.Errorf("%w: %q", ErrInvalidKeyPairType, alg.String())
			}
			return fmt.Errorf("invalid %s type: %q", alg.algorithmFamily(), alg.String())
		}
	}
	return nil
}

// validateSuites returns an error unless every algorithm of every suite is
// valid.
func validateSuites(suites []Suite) error {
	for _, s := range suites {
		if err := validateAlgorithms(s.algorithms()); err != nil {
			return fmt.Errorf("invalid suite: %w", err)
		}
	}
	return nil
}

// algorithmKeys returns the allow list keys of valid algorithms.
func algorithmKeys(algorithms []Algorithm) []allowedKey {
	keys := make([]allowedKey, 0, len(algorithms))
	for _, alg := range algorithms {
		keys = append(keys, keyOf(alg))
	}
	return keys
}

// suiteKeys returns the allow list keys of the algorithms of valid suites.
func suiteKeys(suites []Suite) []allowedKey {
	keys := make([]allowedKey, 0, len(suites)*len(Suite{}.algorithms()))
	for _, s := range suites {
		keys = append(keys, algorithmKeys(s.algorithms())...)
	}
	return keys
}
