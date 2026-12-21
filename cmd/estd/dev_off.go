//go:build !estddev

package main

import (
	"net/http"

	"github.com/ffbarrie/est/internal/estapi"
)

// devBuild: this is the production build; the development features
// (internal/faults) aren't compiled in. Build with -tags estddev for them.
const devBuild = false

func setupDev(*estapi.Server, *http.ServeMux) {}
