module github.com/ffbarrie/est

go 1.26.0

// The Go release to build with: CI (setup-go) and an older local Go
// (GOTOOLCHAIN=auto) both use it. Keep it equal to the Dockerfile's
// golang image.
toolchain go1.26.5

require golang.org/x/crypto v0.54.0
