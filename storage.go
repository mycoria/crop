package crop

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"
)

// StoredKey is an intermediary format used for exporting and importing keys:
// a key of a type, which is a private key if IsPrivate is set. Make one with
// NewStoredKey, a loader or Export, and burn it once its key is loaded or
// encoded. Copies of a StoredKey share its key and its Burn. Its methods are
// safe for concurrent use, except those that change its fields: the
// unmarshalers, and Burn of a StoredKey without a key.
//
// fmt prints a StoredKey without its key. Text, Bytes and JSON encode it with
// its key, as do encoding/json and CBOR. CBOR always encodes it in its
// default mode and decodes it as LoadKeyFromBytes does, also inside a value
// that the caller encodes or decodes with other modes. An encoder that reads
// only exported fields, such as encoding/gob or a YAML package, leaves the
// key out: encode the result of Text, Bytes or JSON with one. Hold a
// StoredKey in a named field, not embedded: a struct that embeds one, or a
// pointer to one, gets its marshalers, so that encoding/json and CBOR encode
// and decode the struct as the stored key alone, decoding into a nil embedded
// pointer fails, and encoding one panics.
type StoredKey struct {
	Type      string
	IsPrivate bool

	// secret holds the key two pointers away, so that fmt prints only
	// addresses where it calls no Format method, also for a StoredKey held by
	// value (see the package documentation). It is nil for a StoredKey
	// without a key, such as the zero value, until Burn.
	secret *storedKeySecret
}

// storedKeySecret holds the key of a StoredKey.
type storedKeySecret struct {
	// lock keeps Burn from clearing the key while it is in use.
	lock sync.RWMutex
	// key is nil after Burn.
	key *[]byte
}

// storedKeyEncoding is the CBOR and JSON encoding of a StoredKey.
type storedKeyEncoding struct {
	Type      string `cbor:"t,omitzero" json:"t,omitzero"`
	IsPrivate bool   `cbor:"p,omitzero" json:"p,omitzero"`
	Key       []byte `cbor:"k,omitzero" json:"k,omitzero"`
}

// drop clears the key of a decoded encoding that becomes no stored key, so
// that a private key does not stay in memory because its stored key was
// refused. A decoder that fails leaves what it decoded of a key in the
// encoding. It does nothing for nil, which a decoder leaves when it fails
// before it decodes anything, such as for input that is not well-formed.
func (encoded *storedKeyEncoding) drop() {
	if encoded != nil {
		clear(encoded.Key)
	}
}

// storedKeyDecMode decodes the CBOR format of a stored key with its fields
// "t", "p" and "k" only, each at most once: a repeated field, an unknown field
// and a field name in another case fail. CBOR's default mode takes the first
// of a repeated field and encoding/json the last, so that two programs could
// read different keys from the same data. The other options are cbor's
// defaults, which bound nesting and the number of elements, and refuse a type
// name that is no text or not UTF-8, as the encoders of a stored key do.
var storedKeyDecMode = mustDecMode(cbor.DecOptions{
	DupMapKey:         cbor.DupMapKeyEnforcedAPF,
	ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
})

// NewStoredKey returns a stored key of the type that holds a copy of the key,
// a private key if private is set. It checks neither: LoadKeyPair does. Nor
// does it bound them, as the formats do: Bytes, JSON and the CBOR and JSON
// marshalers fail for a type name of more than 256 bytes or a key of more
// than 8 KiB, several times what the supported key pairs need, which their
// loaders refuse, and for a type name that is not UTF-8. Text has no error to
// return, and encodes a stored key of any size, of which LoadKeyFromText
// refuses more than 4096 bytes.
func NewStoredKey(keyType string, private bool, key []byte) *StoredKey {
	return newStoredKey(keyType, private, bytes.Clone(key))
}

// newStoredKey returns a stored key that takes the key.
func newStoredKey(keyType string, private bool, key []byte) *StoredKey {
	return &StoredKey{Type: keyType, IsPrivate: private, secret: &storedKeySecret{key: &key}}
}

// Key returns a copy of the key: clear it once it is used. It returns nil
// after Burn and for a StoredKey without a key.
func (sk *StoredKey) Key() []byte {
	var key []byte
	_ = sk.useKey(func(k []byte) error { // Fails only after Burn.
		key = bytes.Clone(k)
		return nil
	})
	return key
}

// useKey calls f with the key, which f must not keep, and returns its error,
// under the lock that keeps Burn from clearing the key meanwhile. It returns
// ErrBurned after Burn, and calls f with nil for a StoredKey without a key.
func (sk *StoredKey) useKey(f func(key []byte) error) error {
	s := sk.secret
	if s == nil {
		return f(nil)
	}
	s.lock.RLock()
	defer s.lock.RUnlock()

	if s.key == nil {
		return ErrBurned
	}
	return f(*s.key)
}

// Format writes the stored key as "crop.StoredKey("<type>", private)", or
// public, for every verb, so that fmt never prints its key. It quotes the
// type, which comes from storage, with Go escapes for everything but
// printable ASCII. It has a value receiver, so that fmt calls it for a
// StoredKey held by value too.
func (sk StoredKey) Format(f fmt.State, _ rune) {
	formatSecretHolder(f, "StoredKey", strconv.QuoteToASCII(sk.Type)+", "+sk.kind())
}

// Burn clears the key, so that a private key does not stay in memory once it
// is loaded or encoded, and makes the stored key and its copies unusable:
// Bytes, JSON, the CBOR and JSON marshalers and unmarshalers and LoadKeyPair
// fail with ErrBurned afterwards, and Text encodes no key. Go cannot guarantee wiping
// every copy, such as the encodings that the stored key made or the copies
// that Key returned. A StoredKey without a key, such as the zero value, holds
// no secret, and Burn changes its fields to make it unusable: burn one only
// where no other goroutine uses it.
func (sk *StoredKey) Burn() {
	s := sk.secret
	if s == nil {
		sk.secret = &storedKeySecret{} // Holds no key, as after Burn.
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.key != nil {
		clear(*s.key)
	}
	s.key = nil
}

// kind returns "private" for a private key and "public" for a public one, as
// the text format names them.
func (sk *StoredKey) kind() string {
	if sk.IsPrivate {
		return "private"
	}
	return "public"
}

// IsType checks whether the stored key is of the expected type, using case
// insensitive matching for the letters A to Z only: every other byte of the
// two names must be the same.
func (sk *StoredKey) IsType(expected string) bool {
	return equalTypeName(sk.Type, expected)
}

// FindStoredKeyType finds the type of the given stored key using the given
// acceptable types, using case insensitive matching as IsType does.
func FindStoredKeyType[T ~string](sk *StoredKey, acceptable []T) (found T, ok bool) {
	for _, entry := range acceptable {
		if equalTypeName(sk.Type, string(entry)) {
			return entry, true
		}
	}
	var zero T
	return zero, false
}

// equalTypeName returns whether two type names are the same but for the case
// of the letters A to Z. It folds no other letter, as Unicode's case folding
// in strings.EqualFold does: that takes the long s (U+017F) for an s and the
// Kelvin sign (U+212A) for a k, so that a stored key named
// "MLDſA65-Ed25519-SHA512" would load as a key of that type, under a name in
// which a program that compares bytes does not find the type.
func equalTypeName(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// lowerASCII returns the lower case letter of an upper case letter from A to
// Z, and every other byte as it is.
func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// Text returns the stored key formatted in text format. After Burn, it
// encodes no key. It encodes a stored key of any size, also one whose text
// LoadKeyFromText refuses as longer than 4096 bytes.
func (sk *StoredKey) Text() string {
	var encoded string
	_ = sk.useKey(func(key []byte) error { // Fails only after Burn.
		// base58.Encode is not constant time: its arithmetic and table
		// lookups depend on the key's bytes, also those of a private key.
		// The result is a string, which Go cannot clear.
		encoded = base58.Encode(key)
		return nil
	})
	return fmt.Sprintf(
		"%s:%s:%s",
		sk.Type,
		sk.kind(),
		encoded,
	)
}

// maxKeyTextSize bounds the text format: the longest supported key, a
// 2725-byte MLDSA87-ECDSA-P521-SHA512 public key, encodes to about 3750 base58
// characters with its type. Decoding base58 is quadratic, so unbounded input
// would allow a CPU DoS; decoding 4096 characters takes well under a
// millisecond.
const maxKeyTextSize = 4096

// LoadKeyFromText loads a stored key from the text format.
func LoadKeyFromText(text string) (*StoredKey, error) {
	if len(text) > maxKeyTextSize {
		return nil, fmt.Errorf("%w: text key longer than %d bytes", ErrInvalidFormat, maxKeyTextSize)
	}
	key := &StoredKey{}

	// Split into chunks.
	chunks := strings.Split(text, ":")
	if len(chunks) != 3 {
		return nil, ErrInvalidFormat
	}

	// Check key type very basic.
	// Actual type is checked later with IsType().
	if chunks[0] == "" {
		return nil, ErrInvalidKeyPairType
	}
	key.Type = chunks[0]

	// Check if private.
	switch chunks[1] {
	case "public":
		key.IsPrivate = false
	case "private":
		key.IsPrivate = true
	default:
		return nil, ErrInvalidFormat
	}

	// Parse key data. Decode rejects characters outside the alphabet, and
	// each byte string has one encoding. It takes time quadratic in the
	// length, which maxKeyTextSize bounds, and is not constant time; see Text.
	keyData, err := base58.Decode(chunks[2])
	if err != nil {
		return nil, ErrInvalidFormat
	}
	key.secret = &storedKeySecret{key: &keyData}

	return key, nil
}

// Bytes returns the stored key formatted in binary format. It fails with
// ErrBurned after Burn, and with ErrInvalidFormat for a type name of more
// than 256 bytes or one that is not UTF-8, and for a key of more than 8 KiB,
// none of which LoadKeyFromBytes loads.
func (sk *StoredKey) Bytes() ([]byte, error) {
	return sk.MarshalCBOR()
}

// maxKeyEncodingSize bounds the CBOR and JSON formats: the longest supported
// key, a 2725-byte MLDSA87-ECDSA-P521-SHA512 public key, encodes to 2760 bytes
// of CBOR and 3676 of JSON. Decoding takes time and memory in proportion to
// its input, so unbounded input would let a peer that sends a key use up
// both. The bound leaves room for white space and for the other encodings of a
// key that the decoders accept, such as an array of integers for its bytes.
const maxKeyEncodingSize = 16 * 1024

// maxKeyTypeSize and maxKeySize bound the type name and the key that the CBOR
// and JSON loaders accept, at several times the longest supported ones: a type
// name of 25 bytes and a key of 2725 bytes. They keep every encoding of a
// stored key that a loader accepted within maxKeyEncodingSize, so that the
// loader accepts it again: JSON, the longest, writes a byte of a type name in
// up to six bytes, such as "<", and three bytes of a key in four. The CBOR
// and JSON encoders refuse a longer type name or key too, and a type name
// that is not UTF-8, of which JSON would write each invalid byte in three.
const (
	maxKeyTypeSize = 256
	maxKeySize     = 8 * 1024
)

// checkKeyEncodingSize refuses the CBOR or JSON encoding of a stored key that
// is longer than maxKeyEncodingSize, before any of it is decoded.
func checkKeyEncodingSize(format string, data []byte) error {
	if len(data) > maxKeyEncodingSize {
		return fmt.Errorf("%w: %s key longer than %d bytes", ErrInvalidFormat, format, maxKeyEncodingSize)
	}
	return nil
}

// errNoCBORKey is returned for a CBOR format of no bytes. The decoder returns
// io.EOF for it, and for no other input, which a program that loads keys one
// after another would take for the end of its input, not for a key that
// failed to load.
var errNoCBORKey = fmt.Errorf("%w: no CBOR data", ErrInvalidFormat)

// errMalformedCBOR is returned for a CBOR format that is not one well-formed
// data item within the decoder's limits, in place of the decoder's error,
// which quotes the input: of a length that does not fit an int the bytes, up
// to eight, as a number, and a simple value or the bits of an item's first
// byte that it refuses. These can be bytes of a key, and errors are logged.
// So the error does not tell what is wrong with the input, such as that it
// ends early or that data follows the key.
var errMalformedCBOR = fmt.Errorf("%w: CBOR data is not one well-formed item within the decoder's limits", ErrInvalidFormat)

// LoadKeyFromBytes loads a stored key from the binary format: a CBOR map with
// the fields "t", "p" and "k", each at most once and no other. It fails with
// ErrInvalidFormat for no input, for more than 16 KiB of it, which it does not
// decode, for a stored key without a type name or without a key, which Bytes
// encodes all the same, and for a type name of more than 256 bytes or a key of
// more than 8 KiB. Its error for input that is not well-formed CBOR tells no
// more than that, as the decoder's would quote the input.
func LoadKeyFromBytes(data []byte) (*StoredKey, error) {
	if err := checkKeyEncodingSize("CBOR", data); err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errNoCBORKey
	}
	// Wellformed runs the check that Unmarshal begins with, in the same
	// mode: that the input is one well-formed data item within the mode's
	// limits, with no data after it. Its error quotes the input, so return
	// crop's own for it (see errMalformedCBOR). Unmarshal repeats the check,
	// which passes then, and so fails only for what it decodes. Where an
	// int has 32 bits, the decoder reads only the low 32 bits of a length
	// of eight bytes, in this check as when it decodes, and so accepts
	// input there that it refuses where an int has 64 bits.
	if storedKeyDecMode.Wellformed(data) != nil {
		return nil, errMalformedCBOR
	}
	var encoded storedKeyEncoding
	// Unmarshal refuses repeated and unknown fields and field names in
	// another case (see storedKeyDecMode), and bounds nesting and the number
	// of elements. It still accepts many encodings of a key, such as
	// indefinite lengths, tags, null fields, and an array of integers for the
	// key's bytes. LoadKeyPair validates the key itself.
	err := storedKeyDecMode.Unmarshal(data, &encoded)
	if err != nil {
		// A field that Unmarshal refuses leaves what it decoded of the
		// others in encoded: the key before an unknown field, and also the
		// key after a type name that is no text.
		encoded.drop()
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, cborErrorWithoutValue(err))
	}
	return loadStoredKeyEncoding(&encoded)
}

// cborErrorWithoutValue returns an error of CBOR's decoder without the value
// that it quotes of the input. For an integer that does not fit its field,
// the decoder prints the integer: a byte of the key where a program wrote the
// key as an array of integers, and for a bignum more digits than the input
// has bytes. Errors are logged, and must hold no secret. The error keeps its
// type, the kind of the value and the field.
//
// The decoder's errors still quote the name of a repeated field. Its errors
// for input that is not well-formed quote more of the input, and never get
// here: the loaders check for such input first (see errMalformedCBOR).
func cborErrorWithoutValue(err error) error {
	if typeErr, ok := errors.AsType[*cbor.UnmarshalTypeError](err); ok {
		return &cbor.UnmarshalTypeError{
			CBORType:        typeErr.CBORType,
			GoType:          typeErr.GoType,
			StructFieldName: typeErr.StructFieldName,
		}
	}
	return err
}

// JSON returns the stored key as json. It fails with ErrBurned after Burn,
// and with ErrInvalidFormat for a type name of more than 256 bytes or one
// that is not UTF-8, which JSON cannot hold as it is, and for a key of more
// than 8 KiB, which LoadKeyFromJSON refuses.
func (sk *StoredKey) JSON() ([]byte, error) {
	return sk.MarshalJSON()
}

// LoadKeyFromJSON loads a stored key from json: an object with the members
// "t", "p" and "k", each at most once and no other. It fails with
// ErrInvalidFormat for more than 16 KiB of input, which it does not decode,
// for a stored key without a type name or without a key, which JSON encodes
// all the same, and for a type name of more than 256 bytes or a key of more
// than 8 KiB.
func LoadKeyFromJSON(data []byte) (*StoredKey, error) {
	if err := checkKeyEncodingSize("JSON", data); err != nil {
		return nil, err
	}
	encoded, err := decodeStoredKeyJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	if encoded == nil { // null
		return nil, ErrInvalidFormat
	}
	return loadStoredKeyEncoding(encoded)
}

// storedKeyJSONOptions are the options with which the JSON format of a stored
// key is decoded: those of json.Unmarshal, DefaultOptionsV1, but with the
// members "t", "p" and "k" only, each at most once. JoinOptions lets a later
// option override an earlier one. A repeated member fails, also one whose
// name is written with escapes, and so does an unknown member, such as a name
// in another case: json.Unmarshal would match the names without regard to
// case, let the last of a repeated member win and ignore unknown ones, while
// CBOR's default mode takes the first, so that two programs could read
// different keys from the same data.
//
// The error for an unknown member quotes its name, which is as long as the
// loaders let the input be. A build with GOEXPERIMENT=nojsonv2 leaves out
// encoding/json/v2 and jsontext, so crop does not build with it.
var storedKeyJSONOptions = jsonv2.JoinOptions(
	json.DefaultOptionsV1(),
	jsontext.AllowDuplicateNames(false),
	jsonv2.MatchCaseInsensitiveNames(false),
	jsonv2.RejectUnknownMembers(true),
)

// decodeStoredKeyJSON decodes the JSON format of a stored key into a new
// encoding, and returns nil for null. It fails for a repeated or an unknown
// member (see storedKeyJSONOptions) and for data after the stored key, and
// then clears what it decoded of a key. Its error for a value that does not
// fit its member names no value of the input (see jsonErrorWithoutValue).
func decodeStoredKeyJSON(data []byte) (*storedKeyEncoding, error) {
	var encoded *storedKeyEncoding // Stays nil for null.
	// Unmarshal reads the data in place, without a copy of the whole; what
	// its working memory holds of a private key, crop cannot clear. It
	// decodes each value as json.Unmarshal does, so it still accepts many
	// encodings of a key: white space, escapes, null members, and Key in
	// base64 with any padding bits and line breaks, or as an array of
	// integers. LoadKeyPair validates the key itself.
	if err := jsonv2.Unmarshal(data, &encoded, storedKeyJSONOptions); err != nil {
		// Input that is no single JSON value, or that repeats a member,
		// fails before Unmarshal decodes any of it, and leaves encoded nil.
		// A member that it refuses then, such as an unknown one, leaves
		// what it decoded of the others in encoded, before it and after it.
		encoded.drop()
		return nil, jsonErrorWithoutValue(err)
	}
	return encoded, nil
}

// jsonErrorWithoutValue returns an error of JSON's decoder without the value
// that it quotes of the input, as cborErrorWithoutValue does. For a number
// that does not fit its field, the decoder names the value as, say,
// "number -91": a byte of the key where a program wrote the key as an array
// of numbers, and as long as the input lets a number be. The error keeps its
// type, the kind of the value and the field.
//
// Other errors of the decoder still quote the input: the name of an unknown
// member, and for input that is no JSON, the character at which it stops, or
// an escape sequence in a string that is none, of up to six bytes.
func jsonErrorWithoutValue(err error) error {
	if typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
		withoutValue := *typeErr
		withoutValue.Value, _, _ = strings.Cut(typeErr.Value, " ")
		return &withoutValue
	}
	return err
}

// loadStoredKeyEncoding returns the stored key of a decoded encoding, which
// must have a type and a key, neither longer than the loaders accept. The
// stored key takes the key of the encoding; that of an encoding that it
// refuses is cleared.
func loadStoredKeyEncoding(encoded *storedKeyEncoding) (*StoredKey, error) {
	if len(encoded.Type) == 0 || len(encoded.Key) == 0 {
		encoded.drop()
		return nil, ErrInvalidFormat
	}
	if err := encoded.checkDecodedSize(); err != nil {
		return nil, err
	}
	return newStoredKey(encoded.Type, encoded.IsPrivate, encoded.Key), nil
}

// checkDecodedSize refuses a decoded encoding as checkSize does, and clears
// the key of one that it refuses, as that one becomes no stored key.
func (encoded *storedKeyEncoding) checkDecodedSize() error {
	if err := encoded.checkSize(); err != nil {
		encoded.drop()
		return err
	}
	return nil
}

// checkSize refuses an encoding whose type name is longer than maxKeyTypeSize
// or whose key is longer than maxKeySize, a decoded one or one that is about
// to be written. It only reads the encoding.
func (encoded *storedKeyEncoding) checkSize() error {
	switch {
	case len(encoded.Type) > maxKeyTypeSize:
		return fmt.Errorf("%w: key type name longer than %d bytes", ErrInvalidFormat, maxKeyTypeSize)
	case len(encoded.Key) > maxKeySize:
		return fmt.Errorf("%w: key longer than %d bytes", ErrInvalidFormat, maxKeySize)
	}
	return nil
}

// encoding returns the encoding of the stored key, its key included, to f,
// which must not keep it. It fails with ErrBurned after Burn, and with
// ErrInvalidFormat for what the loaders do not load again: a type name or a
// key that is longer than they accept, and a type name that is not UTF-8,
// which CBOR's decoder refuses and JSON writes with U+FFFD for each invalid
// byte, as another name. A program that stored such a key and kept no other
// copy could not load it again. The key is the stored key's own, and stays as
// it is.
func (sk *StoredKey) encoding(f func(encoded *storedKeyEncoding) error) error {
	return sk.useKey(func(key []byte) error {
		encoded := &storedKeyEncoding{Type: sk.Type, IsPrivate: sk.IsPrivate, Key: key}
		if err := encoded.checkSize(); err != nil {
			return err
		}
		if !utf8.ValidString(encoded.Type) {
			return fmt.Errorf("%w: key type name is not UTF-8", ErrInvalidFormat)
		}
		return f(encoded)
	})
}

// checkDecodeInto returns an error if the stored key cannot take a decoded
// one: for nil, so that the unmarshalers of a caller's struct that embeds a
// nil *StoredKey fail rather than panic on any input, and ErrBurned after
// Burn, so that decoding does not make a burned stored key usable again.
func (sk *StoredKey) checkDecodeInto() error {
	if sk == nil {
		return fmt.Errorf("%w: decoding into a nil StoredKey", ErrInvalidFormat)
	}
	return sk.useKey(func([]byte) error { return nil }) // Fails only after Burn.
}

// MarshalCBOR encodes the stored key, its key included, as Bytes does, also
// where CBOR encodes a StoredKey inside a value of the caller's, in CBOR's
// default mode. It fails as Bytes does: with ErrBurned after Burn, for a
// type name or a key beyond the loaders' bounds, and for a type name that is
// not UTF-8.
func (sk StoredKey) MarshalCBOR() (data []byte, err error) {
	err = sk.encoding(func(encoded *storedKeyEncoding) (err error) {
		// Marshal writes the fields in their order, without the zero ones;
		// the result holds a private key as it is, in a new slice.
		data, err = cbor.Marshal(encoded)
		return err
	})
	return data, err
}

// UnmarshalCBOR decodes a stored key that MarshalCBOR encoded into the stored
// key, which it replaces as a whole, so that copies made before keep the
// previous key. It does not clear that key, which stays in memory: to clear
// it, burn a copy made before. It leaves the stored key as it is for CBOR
// null and undefined, as CBOR does for a struct. It checks neither the type
// nor the key: LoadKeyPair does. It fails with ErrBurned after Burn, for a nil
// stored key, such as the nil pointer that a caller's struct embeds, and with
// ErrInvalidFormat for no input, for more than 16 KiB of it, which it does
// not decode, for input that is not well-formed CBOR, and for a type name of
// more than 256 bytes or a key of more than 8 KiB. As LoadKeyFromBytes does,
// it fails for a field that is repeated or unknown. A CBOR decoder that
// calls it has checked its input before, and returns its own error for input
// that is not well-formed, which can quote the input.
func (sk *StoredKey) UnmarshalCBOR(data []byte) error {
	if err := sk.checkDecodeInto(); err != nil {
		return err
	}
	if err := checkKeyEncodingSize("CBOR", data); err != nil {
		return err
	}
	if len(data) == 0 {
		return errNoCBORKey
	}
	// As in LoadKeyFromBytes. A decoder of the caller's that calls this
	// method has checked its whole input before, and returns its own error
	// for input that is not well-formed; this check then fails only for
	// what that decoder's mode allows beyond the limits of this one.
	if storedKeyDecMode.Wellformed(data) != nil {
		return errMalformedCBOR
	}
	var encoded *storedKeyEncoding // Stays nil for null and undefined.
	// Unmarshal accepts the encodings that LoadKeyFromBytes accepts, as it
	// decodes in the same mode. Decoding into a new encoding, rather than
	// into sk, leaves sk as it is if decoding fails.
	if err := storedKeyDecMode.Unmarshal(data, &encoded); err != nil {
		encoded.drop()
		return cborErrorWithoutValue(err)
	}
	if encoded != nil {
		if err := encoded.checkDecodedSize(); err != nil {
			return err
		}
		*sk = *newStoredKey(encoded.Type, encoded.IsPrivate, encoded.Key)
	}
	return nil
}

// MarshalJSON encodes the stored key, its key included, as JSON does, also
// where encoding/json encodes a StoredKey inside a value of the caller's. It
// fails as JSON does: with ErrBurned after Burn, for a type name or a key
// beyond the loaders' bounds, and for a type name that is not UTF-8.
func (sk StoredKey) MarshalJSON() (data []byte, err error) {
	err = sk.encoding(func(encoded *storedKeyEncoding) (err error) {
		// Marshal writes Key in base64; the result holds a private key as
		// it is, in a new slice.
		data, err = json.Marshal(encoded)
		return err
	})
	return data, err
}

// UnmarshalJSON decodes a stored key that MarshalJSON encoded into the stored
// key, which it replaces as a whole, so that copies made before keep the
// previous key. It does not clear that key, which stays in memory: to clear
// it, burn a copy made before. It leaves the stored key as it is for null, as
// encoding/json expects. It checks neither the type nor the key: LoadKeyPair
// does. It fails with ErrBurned after Burn, for a nil stored key, such as the
// nil pointer that a caller's struct embeds, and with ErrInvalidFormat for
// more than 16 KiB of input, which it does not decode, and for a type name of
// more than 256 bytes or a key of more than 8 KiB. As LoadKeyFromJSON does, it
// fails for a member that is repeated or unknown.
func (sk *StoredKey) UnmarshalJSON(data []byte) error {
	if err := sk.checkDecodeInto(); err != nil {
		return err
	}
	if err := checkKeyEncodingSize("JSON", data); err != nil {
		return err
	}
	// Decoding into a new encoding, rather than into sk, leaves sk as it is
	// if decoding fails. The encoding is nil for null.
	encoded, err := decodeStoredKeyJSON(data)
	if err != nil {
		return err
	}
	if encoded != nil {
		if err := encoded.checkDecodedSize(); err != nil {
			return err
		}
		*sk = *newStoredKey(encoded.Type, encoded.IsPrivate, encoded.Key)
	}
	return nil
}
