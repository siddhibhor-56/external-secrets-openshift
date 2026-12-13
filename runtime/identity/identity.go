/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package identity defines the contract between core and providers for
// store-scoped identity credentials. Core binds a StoreIdentity handle to
// the context before calling a provider's NewClient; the provider asks the
// handle for a token with the audiences from the store spec.
//
// The implementation lives in the core module (pkg/spiffe) so that
// provider modules never import SPIFFE or gRPC code.
package identity

import (
	"context"
	"errors"
	"time"
)

// ErrNotConfigured is returned by a StoreIdentity handle when the store
// requests a SPIFFE identity but the controller was started without the
// SPIFFE Broker API configured.
var ErrNotConfigured = errors.New("SPIFFE Broker API is not configured on the controller")

// Token is a short-lived identity credential for a store.
type Token struct {
	// Value is the encoded credential, e.g. a JWT-SVID in JWS compact
	// serialization.
	Value string
	// ExpiresAt is the time at which the credential stops being valid.
	ExpiresAt time.Time
}

// StoreIdentity mints credentials for one store. The subject is fixed by
// core when the handle is created; callers choose only the audiences.
//
// Implementations must be safe for concurrent use.
type StoreIdentity interface {
	// JWT returns a JWT-SVID for the bound store with the given audiences.
	JWT(ctx context.Context, audiences []string) (Token, error)
}

type contextKey struct{}

// WithStore attaches a store-scoped identity handle to the context.
func WithStore(ctx context.Context, id StoreIdentity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// FromContext returns the store-scoped identity handle from the context.
// When no handle is bound, e.g. because the controller has no SPIFFE
// Broker API configured, it returns a handle whose JWT method fails with
// ErrNotConfigured. It never returns nil.
func FromContext(ctx context.Context) StoreIdentity {
	if id, ok := ctx.Value(contextKey{}).(StoreIdentity); ok && id != nil {
		return id
	}
	return notConfigured{}
}

type notConfigured struct{}

func (notConfigured) JWT(_ context.Context, _ []string) (Token, error) {
	return Token{}, ErrNotConfigured
}
