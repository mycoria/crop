# Justfile for CROP - Cryptographic Routines, Operations & Primitives

# Check this module on its own, as CI does: a go.work in a parent directory
# would otherwise build it against other modules, or fail if it leaves it out.
export GOWORK := "off"

# Default recipe: list all available commands
default:
    @just --list

# Check the golangci-lint config, as CI does, then lint with the version pinned in tools/go.mod, also the build with Go's runtime/secret experiment
lint:
    @echo "Running golangci-lint..."
    @go tool -modfile=tools/go.mod golangci-lint config verify
    @go tool -modfile=tools/go.mod golangci-lint run --timeout=5m
    @GOEXPERIMENT=runtimesecret go tool -modfile=tools/go.mod golangci-lint run --timeout=5m

# Run tests
test:
    @echo "Running tests..."
    @go test -v ./...

# Run tests with the race detector and fail below the coverage floor
cover:
    @sh scripts/coverage.sh

# Run tests with coverage and write an HTML report, also below the coverage floor
test-coverage:
    @COVERAGE_MIN=0 sh scripts/coverage.sh
    @go tool cover -html=coverage.out -o coverage.html
    @echo "Coverage report generated: coverage.html"

# Run the tests with Go's runtime/secret experiment, with which crop erases what making keys leaves in memory
test-secret:
    @GOEXPERIMENT=runtimesecret go test ./...

# Run the tests on 386, where an int has 32 bits; needs a machine that runs linux/386 binaries, as linux/amd64 does, or an emulator
test-386:
    @GOARCH=386 go test ./...

# Run every fuzz target briefly (override the time per target with FUZZTIME=30s)
fuzz:
    @sh scripts/fuzz.sh

# Report known vulnerabilities the code can reach, with govulncheck pinned in tools/govulncheck/go.mod
vuln:
    @go tool -modfile=tools/govulncheck/go.mod govulncheck ./...

# Check that every module is tidy and the module cache matches go.sum
modules:
    @sh scripts/check-modules.sh

# Build the project
build:
    @echo "Building..."
    @go build ./...

# Format the code with the formatters that lint checks, as .golangci.yml configures them
fmt:
    @echo "Formatting code..."
    @go tool -modfile=tools/go.mod golangci-lint fmt

# Tidy dependencies
tidy:
    @echo "Tidying dependencies..."
    @go mod tidy

# Clean build artifacts
clean:
    @echo "Cleaning..."
    @rm -f coverage.out coverage.html

# Run everything CI runs, without changing files: lint (with the format check), tests, tests with the runtime/secret experiment, tests on 386, fuzzing, vulnerability scan and module checks
check: lint cover test-secret test-386 fuzz vuln modules
    @echo "All checks passed!"
