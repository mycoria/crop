package crop

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"
)

// StoredKey is an intermediary format used for exporting and importing keys.
// Key holds a private key if IsPrivate is set: fmt prints a StoredKey without
// its key, but not in an unexported field of another struct (see the package
// documentation), and Text, Bytes and JSON encode it, as do encoding/json and
// CBOR. Burn it once the key is loaded or encoded. A StoredKey is not safe for
// concurrent use.
type StoredKey struct {
	Type      string `cbor:"t,omitzero" json:"t,omitzero"`
	IsPrivate bool   `cbor:"p,omitzero" json:"p,omitzero"`
	Key       []byte `cbor:"k,omitzero" json:"k,omitzero"`

	// burned makes Bytes, JSON and LoadKeyPair fail with ErrBurned after
	// Burn. The encodings leave it out.
	burned bool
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
// is loaded or encoded, and makes the stored key unusable: Bytes, JSON and
// LoadKeyPair fail with ErrBurned afterwards, and Text encodes no key. Go
// cannot guarantee wiping every copy, such as the encodings that the stored
// key made. A copy of the stored key made before Burn shares the cleared key,
// but is not burned.
func (sk *StoredKey) Burn() {
	clear(sk.Key)
	sk.Key = nil
	sk.burned = true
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
// insensitive matching.
func (sk *StoredKey) IsType(expected string) bool {
	return strings.EqualFold(sk.Type, expected)
}

// FindStoredKeyType finds the type of the given stored key using the given
// acceptable types, using case insensitive matching.
func FindStoredKeyType[T ~string](sk *StoredKey, acceptable []T) (found T, ok bool) {
	for _, entry := range acceptable {
		if strings.EqualFold(sk.Type, string(entry)) {
			return entry, true
		}
	}
	var zero T
	return zero, false
}

// Text returns the stored key formatted in text format.
func (sk *StoredKey) Text() string {
	// base58.Encode is not constant time: its arithmetic and table lookups
	// depend on the key's bytes, also those of a private key. The result is a
	// string, which Go cannot clear.
	return fmt.Sprintf(
		"%s:%s:%s",
		sk.Type,
		sk.kind(),
		base58.Encode(sk.Key),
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
	key.Key = keyData

	return key, nil
}

// Bytes returns the stored key formatted in binary format. It fails with
// ErrBurned after Burn.
func (sk *StoredKey) Bytes() ([]byte, error) {
	if sk.burned {
		return nil, ErrBurned
	}
	// Marshal writes the fields in their order, without the zero ones; the
	// result holds a private key as it is, in a new slice.
	return cbor.Marshal(sk)
}

// LoadKeyFromBytes loads a stored key from the binary format.
func LoadKeyFromBytes(data []byte) (*StoredKey, error) {
	key := &StoredKey{}
	// Unmarshal uses CBOR's default options: it bounds nesting and the
	// number of elements, but accepts many encodings of a key, such as
	// unknown and duplicate keys, field names in any case, indefinite
	// lengths, tags, null fields, and an array of integers for the key's
	// bytes. LoadKeyPair validates the key itself.
	err := cbor.Unmarshal(data, key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	if len(key.Type) == 0 || len(key.Key) == 0 {
		return nil, ErrInvalidFormat
	}
	return key, nil
}

// JSON returns the stored key as json. It fails with ErrBurned after Burn.
func (sk *StoredKey) JSON() ([]byte, error) {
	if sk.burned {
		return nil, ErrBurned
	}
	// Marshal writes Key in base64; the result holds a private key as it is,
	// in a new slice.
	return json.Marshal(sk)
}

// LoadKeyFromJSON loads a stored key from json.
func LoadKeyFromJSON(data []byte) (*StoredKey, error) {
	key := &StoredKey{}
	// Unmarshal accepts many encodings of a key. For example, it matches keys
	// without regard to case, lets a repeated key win, ignores unknown keys,
	// and decodes Key from base64 with any padding bits and line breaks, or
	// from an array of integers. LoadKeyPair validates the key itself.
	err := json.Unmarshal(data, key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	if len(key.Type) == 0 || len(key.Key) == 0 {
		return nil, ErrInvalidFormat
	}
	return key, nil
}
