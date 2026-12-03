module github.com/mycoria/crop

retract (
	// MsgAuthCodeHandler.Verify accepts forged MACs with all-zero checksums.
	[v0.3.0, v0.3.1]
	// MsgAuthCodeHandler.Verify accepts forged MACs.
	[v0.2.1-0, v0.3.0-0]
	// MsgAuthCodeHandler.Verify accepts MACs with bytes moved between salt and data.
	[v0.0.0-0, v0.2.0]
)

go 1.26

require (
	filippo.io/edwards25519 v1.2.0
	github.com/fxamacker/cbor/v2 v2.9.2
	github.com/mr-tron/base58 v1.3.0
	github.com/stretchr/testify v1.11.1
	github.com/zeebo/blake3 v0.2.4
	golang.org/x/crypto v0.54.0
)

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/klauspost/cpuid/v2 v2.4.0 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/sys v0.47.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
