//go:build !unix

package openssl

// lockFile is a no-op where flock isn't available: only the in-process
// mutex serializes openssl ca calls there.
func lockFile(path string) (func(), error) { return func() {}, nil }
