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

package vault

import (
	"context"
	"errors"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/vault/fake"
	"github.com/external-secrets/external-secrets/runtime/identity"
)

type staticIdentity struct {
	token identity.Token
	err   error
}

func (s staticIdentity) JWT(_ context.Context, _ []string) (identity.Token, error) {
	return s.token, s.err
}

func makeSPIFFEStore() *esv1.SecretStore {
	store := makeValidSecretStore()
	store.Spec.Provider.Vault.Auth = &esv1.VaultAuth{
		Jwt: &esv1.VaultJwtAuth{
			Path: "jwt",
			Role: "spiffe-role",
			SPIFFE: &esmeta.SPIFFEIdentity{
				Audiences: []string{"vault"},
			},
		},
	}
	return store
}

// TestRequestTokenWithJwtAuthSPIFFE checks that the JWT-SVID from the
// identity handle is exchanged with Vault like any other JWT credential.
func TestRequestTokenWithJwtAuthSPIFFE(t *testing.T) {
	store := makeSPIFFEStore()

	var gotPath string
	var gotData map[string]any
	logical := &fake.Logical{
		WriteWithContextFn: func(_ context.Context, path string, data map[string]any) (*vault.Secret, error) {
			gotPath = path
			gotData = data
			return &vault.Secret{
				Auth: &vault.SecretAuth{ClientToken: "vault-token"},
			}, nil
		},
	}
	vaultClient, err := NewVaultClient(vault.DefaultConfig())
	if err != nil {
		t.Fatalf("failed to create vault client: %v", err)
	}
	c := &client{
		store:     store.Spec.Provider.Vault,
		client:    vaultClient,
		logical:   logical,
		namespace: "default",
		storeKind: esv1.SecretStoreKind,
	}

	svid := identity.Token{
		Value:     "header.payload.signature",
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}
	ctx := identity.WithStore(context.Background(), staticIdentity{token: svid})

	err = c.requestTokenWithJwtAuth(ctx, store.Spec.Provider.Vault.Auth.Jwt)
	if err != nil {
		t.Fatalf("expected jwt auth to succeed, got %v", err)
	}
	if gotPath != "auth/jwt/login" {
		t.Errorf("expected login at auth/jwt/login, got %q", gotPath)
	}
	if gotData["jwt"] != svid.Value {
		t.Errorf("expected the jwt-svid as login token, got %v", gotData["jwt"])
	}
	if gotData["role"] != "spiffe-role" {
		t.Errorf("expected role spiffe-role, got %v", gotData["role"])
	}
	if vaultClient.Token() != "vault-token" {
		t.Errorf("expected the vault token to be set, got %q", vaultClient.Token())
	}
}

// TestRequestTokenWithJwtAuthSPIFFENotConfigured checks that a store
// using spiffe fails with identity.ErrNotConfigured when the controller
// has no SPIFFE Broker API configured, instead of falling back to
// another credential.
func TestRequestTokenWithJwtAuthSPIFFENotConfigured(t *testing.T) {
	store := makeSPIFFEStore()

	logical := &fake.Logical{
		WriteWithContextFn: fake.ExpectWriteWithContextNoCall(),
	}
	c := &client{
		store:     store.Spec.Provider.Vault,
		logical:   logical,
		namespace: "default",
		storeKind: esv1.SecretStoreKind,
	}

	err := c.requestTokenWithJwtAuth(context.Background(), store.Spec.Provider.Vault.Auth.Jwt)
	if err == nil {
		t.Fatal("expected an error when no identity handle is bound")
	}
	if !errors.Is(err, identity.ErrNotConfigured) {
		t.Errorf("expected identity.ErrNotConfigured, got %v", err)
	}
}

// TestRequestTokenWithJwtAuthSPIFFEErrorPropagation checks that broker
// failures surface as-is from the vault client.
func TestRequestTokenWithJwtAuthSPIFFEErrorPropagation(t *testing.T) {
	store := makeSPIFFEStore()

	logical := &fake.Logical{
		WriteWithContextFn: fake.ExpectWriteWithContextNoCall(),
	}
	c := &client{
		store:     store.Spec.Provider.Vault,
		logical:   logical,
		namespace: "default",
		storeKind: esv1.SecretStoreKind,
	}

	wantErr := errors.New("spiffe broker api: PermissionDenied: nope")
	ctx := identity.WithStore(context.Background(), staticIdentity{err: wantErr})

	err := c.requestTokenWithJwtAuth(ctx, store.Spec.Provider.Vault.Auth.Jwt)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, wantErr) {
		t.Errorf("expected the broker error to propagate, got %v", err)
	}
}
