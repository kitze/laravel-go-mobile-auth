# laravel-go-mobile-auth

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-mobile-auth.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-mobile-auth)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

PKCE S256 authorization code exchange and hashed opaque bearer sessions for native Swift and Kotlin companion apps on Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-mobile-auth
```

## Key Features

- PKCE S256 authorization code issuance and one-time exchange tailored for native SwiftUI and Kotlin apps.
- Hashed opaque bearer tokens (`zts_mob_`-style prefixes) with sliding and absolute session lifetimes.
- Strict redirect URI allowlisting to prevent mobile deep-link hijacking.
- Pluggable `Store` persistence interface with built-in middleware and in-memory store for tests.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-mobile-auth"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			mobileauth.New(),
		},
	}
}

// Retrieve inside any handler:
// mobile := mobileauth.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
