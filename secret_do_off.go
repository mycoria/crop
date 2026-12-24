//go:build !goexperiment.runtimesecret

package crop

// secretDo calls f. A build with GOEXPERIMENT=runtimesecret uses the secretDo
// of secret_do.go instead, which erases what f leaves in memory.
//
// TODO(runtime/secret): use runtime/secret in every build: remove this file,
// the experiment from the build tags of secret_do.go and secret_do_test.go,
// the CI step and `just test-secret`, and update AGENTS.md and the skills
// that run them — once a Go release ships runtime/secret without
// GOEXPERIMENT=runtimesecret.
func secretDo(f func()) {
	f()
}
