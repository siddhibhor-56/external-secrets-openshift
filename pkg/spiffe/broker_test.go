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

package spiffe

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/go-logr/logr"
	brokerpb "github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/identity"
)

const testSpiffeID = "spiffe://example.org/ns/team-a/secretstore/store"

// signJWT creates an RS256-signed JWT with the given claims. The
// signature is not verified by the broker client; the test only needs a
// structurally valid JWT carrying sub, aud and exp.
func signJWT(t *testing.T, sub string, aud []string, ttl time.Duration) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	claims := map[string]any{
		"sub": sub,
		"aud": aud,
		"exp": time.Now().Add(ttl).Unix(),
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

// fakeBrokerServer implements the Broker API for tests.
type fakeBrokerServer struct {
	brokerpb.UnimplementedAPIServer

	mu       sync.Mutex
	fetches  int
	requests []*brokerpb.FetchJWTSVIDRequest
	mds      []metadata.MD
	respond  func(req *brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error)
}

func (s *fakeBrokerServer) FetchJWTSVID(ctx context.Context, req *brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	s.mu.Lock()
	s.fetches++
	s.requests = append(s.requests, req)
	s.mds = append(s.mds, md)
	respond := s.respond
	s.mu.Unlock()
	// Call the responder outside the lock: it may inspect call counts.
	return respond(req)
}

func (s *fakeBrokerServer) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetches
}

func (s *fakeBrokerServer) lastRequest() *brokerpb.FetchJWTSVIDRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests[len(s.requests)-1]
}

func (s *fakeBrokerServer) lastMetadata() metadata.MD {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mds[len(s.mds)-1]
}

// newTestBroker starts a fake Broker API server on an in-memory gRPC
// connection and returns a Broker wired to it, plus the server.
func newTestBroker(t *testing.T, respond func(req *brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error)) (*Broker, *fakeBrokerServer) {
	t.Helper()

	fake := &fakeBrokerServer{respond: respond}
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	brokerpb.RegisterAPIServer(srv, fake)
	t.Cleanup(srv.Stop)
	go func() {
		_ = srv.Serve(lis)
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
	})

	b := &Broker{
		log:   logr.Discard(),
		cfg:   Config{BrokerEndpoint: "bufnet", BrokerIDs: []string{"spiffe://example.org/broker"}},
		conn:  conn,
		api:   brokerpb.NewAPIClient(conn),
		cache: newTokenCache(),
	}
	return b, fake
}

func okResponder(token string) func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
	return func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
		return &brokerpb.FetchJWTSVIDResponse{
			Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID, Svid: token}},
		}, nil
	}
}

func TestStoreHandleJWTHappyPath(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
	b, fake := newTestBroker(t, okResponder(want))

	store := secretStore("team-a", "store", "uid-1")
	handle := b.For(store)
	assert.IsType(t, &storeHandle{}, handle, "For must bind a store handle")

	tok, err := handle.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	assert.Equal(t, want, tok.Value)
	assert.True(t, tok.ExpiresAt.After(time.Now().Add(50*time.Minute)), "expiry must be parsed from the token")

	// The request must carry the store reference and audiences.
	req := fake.lastRequest()
	k8sRef := &brokerpb.KubernetesObjectReference{}
	require.NoError(t, req.Reference.Reference.UnmarshalTo(k8sRef))
	assert.Equal(t, "secretstores", k8sRef.Type.Plural)
	assert.Equal(t, "external-secrets.io", k8sRef.Type.Group)
	assert.Equal(t, "team-a", k8sRef.Key.Namespace)
	assert.Equal(t, "store", k8sRef.Key.Name)
	assert.Equal(t, "uid-1", k8sRef.Uid)
	assert.Equal(t, []string{"vault"}, req.Audience)

	// The endpoint specification requires the broker metadata header.
	assert.Equal(t, []string{"true"}, fake.lastMetadata().Get(brokerMetadataKey))
}

func TestStoreHandleJWTCachesAndSingleflights(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
	b, fake := newTestBroker(t, okResponder(want))

	store := secretStore("team-a", "store", "uid-1")
	handle := b.For(store)

	// Concurrent misses collapse into a single broker call.
	const n = 8
	var wg sync.WaitGroup
	tokens := make([]string, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := handle.JWT(context.Background(), []string{"vault"})
			tokens[i], errs[i] = tok.Value, err
		}(i)
	}
	wg.Wait()
	for i := range n {
		require.NoError(t, errs[i])
		assert.Equal(t, want, tokens[i])
	}
	assert.Equal(t, 1, fake.callCount(), "concurrent misses must make one broker call")

	// A later call is served from cache.
	tok, err := handle.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	assert.Equal(t, want, tok.Value)
	assert.Equal(t, 1, fake.callCount())

	// Different audiences are fetched separately.
	b2, fake2 := newTestBroker(t, func(req *brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
		token := signJWT(t, testSpiffeID, req.Audience, time.Hour)
		return &brokerpb.FetchJWTSVIDResponse{Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID, Svid: token}}}, nil
	})
	h2 := b2.For(store)
	_, err = h2.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	_, err = h2.JWT(context.Background(), []string{"other"})
	require.NoError(t, err)
	assert.Equal(t, 2, fake2.callCount())
}

func TestStoreHandleJWTCacheKeyOrderInsensitive(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"a", "b"}, time.Hour)
	b, fake := newTestBroker(t, okResponder(want))
	handle := b.For(secretStore("team-a", "store", "uid-1"))

	_, err := handle.JWT(context.Background(), []string{"a", "b"})
	require.NoError(t, err)
	_, err = handle.JWT(context.Background(), []string{"b", "a"})
	require.NoError(t, err)
	assert.Equal(t, 1, fake.callCount(), "reordered audiences must hit the same cache entry")
}

func TestStoreHandleJWTPermanentError(t *testing.T) {
	b, fake := newTestBroker(t, func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
		return nil, status.Error(codes.PermissionDenied, "controller is not authorized for this store")
	})
	handle := b.For(secretStore("team-a", "store", "uid-1"))

	_, err := handle.JWT(context.Background(), []string{"vault"})
	require.Error(t, err)
	assert.True(t, IsPermanentError(err))
	assert.Contains(t, err.Error(), "controller is not authorized for this store")
	reason, msg, ok := StoreConditionReason(err)
	assert.True(t, ok)
	assert.Equal(t, esapi.ReasonSPIFFEPermissionDenied, reason)
	assert.Contains(t, msg, "controller is not authorized for this store")
	assert.Equal(t, 1, fake.callCount(), "permanent errors must not be retried")
}

func TestStoreHandleJWTTransientRetry(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
	var fake *fakeBrokerServer
	b, f := newTestBroker(t, func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
		if fake.callCount() < 2 {
			return nil, status.Error(codes.Unavailable, "broker restarting")
		}
		return &brokerpb.FetchJWTSVIDResponse{
			Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID, Svid: want}},
		}, nil
	})
	fake = f
	handle := b.For(secretStore("team-a", "store", "uid-1"))

	tok, err := handle.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	assert.Equal(t, want, tok.Value)
	assert.Equal(t, 2, fake.callCount(), "transient errors must be retried")
}

func TestStoreHandleJWTRequiresAudiences(t *testing.T) {
	b, _ := newTestBroker(t, okResponder("whatever"))
	handle := b.For(secretStore("team-a", "store", "uid-1"))

	_, err := handle.JWT(context.Background(), nil)
	assert.Error(t, err)
	_, err = handle.JWT(context.Background(), []string{})
	assert.Error(t, err)
}

func TestStoreHandleJWTRejectsBadResponses(t *testing.T) {
	tests := []struct {
		name    string
		respond func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error)
	}{
		{
			name: "no svids",
			respond: func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
				return &brokerpb.FetchJWTSVIDResponse{}, nil
			},
		},
		{
			name: "empty token",
			respond: func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
				return &brokerpb.FetchJWTSVIDResponse{Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID}}}, nil
			},
		},
		{
			name: "garbage token",
			respond: func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
				return &brokerpb.FetchJWTSVIDResponse{Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID, Svid: "not-a-jwt"}}}, nil
			},
		},
		{
			name: "wrong audience",
			respond: func(*brokerpb.FetchJWTSVIDRequest) (*brokerpb.FetchJWTSVIDResponse, error) {
				token := signJWT(t, testSpiffeID, []string{"other"}, time.Hour)
				return &brokerpb.FetchJWTSVIDResponse{Svids: []*brokerpb.JWTSVID{{SpiffeId: testSpiffeID, Svid: token}}}, nil
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, _ := newTestBroker(t, tt.respond)
			handle := b.For(secretStore("team-a", "store", "uid-1"))
			_, err := handle.JWT(context.Background(), []string{"vault"})
			require.Error(t, err)
			assert.True(t, IsPermanentError(err), "bad responses must not be retried")
		})
	}
}

func TestBrokerForPrunesRecreatedStore(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
	b, _ := newTestBroker(t, okResponder(want))

	old := b.For(secretStore("team-a", "store", "uid-1"))
	_, err := old.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	require.Equal(t, 1, b.cache.len())

	// The store is recreated with a new UID: the old entry must go.
	_ = b.For(secretStore("team-a", "store", "uid-2"))
	assert.Equal(t, 0, b.cache.len(), "entries for the previous UID must be pruned")
}

func TestBrokerEvictStore(t *testing.T) {
	want := signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
	b, _ := newTestBroker(t, okResponder(want))

	handle := b.For(secretStore("team-a", "store", "uid-1"))
	_, err := handle.JWT(context.Background(), []string{"vault"})
	require.NoError(t, err)
	require.Equal(t, 1, b.cache.len())

	b.EvictStore(esapi.SecretStoreKind, "team-a", "store")
	assert.Equal(t, 0, b.cache.len())

	// Nil broker must be safe to call.
	var nilBroker *Broker
	assert.NotPanics(t, func() {
		nilBroker.EvictStore(esapi.SecretStoreKind, "team-a", "store")
	})
}

func TestBrokerForUnknownKind(t *testing.T) {
	b, _ := newTestBroker(t, okResponder(want0(t)))

	// SecretStore.GetKind is fixed to the SecretStore kind, so override
	// it with a stub to exercise the unsupported-kind path.
	store := &mysteryStore{secretStore("team-a", "store", "uid-1")}
	handle := b.For(store)
	_, err := handle.JWT(context.Background(), []string{"vault"})
	assert.Error(t, err)
}

// mysteryStore overrides the kind of an embedded SecretStore.
type mysteryStore struct {
	*esapi.SecretStore
}

func (m *mysteryStore) GetKind() string { return "MysteryStore" }

func TestBrokerForNilStore(t *testing.T) {
	b, _ := newTestBroker(t, okResponder(want0(t)))
	handle := b.For(nil)
	require.NotNil(t, handle)
	_, err := handle.JWT(context.Background(), []string{"vault"})
	assert.Error(t, err)
}

// want0 is a helper for tests that never reach the broker.
func want0(t *testing.T) string {
	t.Helper()
	return signJWT(t, testSpiffeID, []string{"vault"}, time.Hour)
}

func TestAuthorizerForIDs(t *testing.T) {
	// Exact and prefix IDs parse.
	a, err := authorizerForIDs([]string{"spiffe://example.org/broker", "spiffe://example.org/spire/agent/"})
	require.NoError(t, err)
	require.NotNil(t, a)

	// Empty list is rejected.
	_, err = authorizerForIDs(nil)
	assert.Error(t, err)

	for _, bad := range []string{
		"not-a-spiffe-id",
		"http://example.org/foo",
		"spiffe://example.org/",
		"  ",
	} {
		_, err := authorizerForIDs([]string{bad})
		assert.Error(t, err, "%q must be rejected", bad)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	_, err := New(Config{})
	assert.Error(t, err)

	_, err = New(Config{BrokerEndpoint: "dns:///broker:443"})
	assert.Error(t, err, "at least one broker ID is required")

	_, err = New(Config{BrokerEndpoint: "dns:///broker:443", BrokerIDs: []string{"nope"}})
	assert.Error(t, err, "invalid broker IDs must be rejected before any connection attempt")
}

func TestErrorIdentity(t *testing.T) {
	e := errorIdentity{err: assert.AnError}
	_, err := e.JWT(context.Background(), []string{"vault"})
	assert.ErrorIs(t, err, assert.AnError)
}

// assert interface compliance.
var (
	_ identity.StoreIdentity = (*storeHandle)(nil)
	_ identity.StoreIdentity = errorIdentity{}
)
