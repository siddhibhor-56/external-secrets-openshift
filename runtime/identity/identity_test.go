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

package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var _ StoreIdentity = staticIdentity{}

type staticIdentity struct {
	token Token
	err   error
}

func (s staticIdentity) JWT(_ context.Context, _ []string) (Token, error) {
	return s.token, s.err
}

func TestFromContextWithoutHandle(t *testing.T) {
	tok, err := FromContext(context.Background()).JWT(context.Background(), []string{"vault"})
	assert.Empty(t, tok.Value)
	assert.True(t, errors.Is(err, ErrNotConfigured), "expected ErrNotConfigured, got %v", err)
}

func TestWithStoreRoundTrip(t *testing.T) {
	want := Token{Value: "jwt", ExpiresAt: time.Now().Add(time.Hour)}
	ctx := WithStore(context.Background(), staticIdentity{token: want})

	tok, err := FromContext(ctx).JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	assert.Equal(t, want, tok)
}

func TestWithStoreNilHandle(t *testing.T) {
	ctx := WithStore(context.Background(), nil)

	// A nil handle must degrade to ErrNotConfigured, never a nil
	// interface dereference.
	_, err := FromContext(ctx).JWT(context.Background(), []string{"vault"})
	assert.True(t, errors.Is(err, ErrNotConfigured), "expected ErrNotConfigured, got %v", err)
}

func TestHandleIsolatesContexts(t *testing.T) {
	ctx := WithStore(context.Background(), staticIdentity{token: Token{Value: "a"}})
	other := context.Background()

	tok, err := FromContext(other).JWT(other, []string{"vault"})
	assert.True(t, errors.Is(err, ErrNotConfigured))
	assert.Empty(t, tok.Value)

	tok, err = FromContext(ctx).JWT(ctx, []string{"vault"})
	require.NoError(t, err)
	assert.Equal(t, "a", tok.Value)
}
