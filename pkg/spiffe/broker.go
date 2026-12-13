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

// Package spiffe implements the controller-side SPIFFE Broker API client.
//
// The controller acts as a SPIFFE Broker: it authenticates to the Broker
// API endpoint with its own X509-SVID, fetched from the SPIFFE Workload
// API, and requests JWT-SVIDs on behalf of SecretStore and
// ClusterSecretStore objects. Providers never import this package; they
// consume store-scoped handles through runtime/identity.
//
// The controller's own SVID is only used for mTLS to the broker endpoint.
// It is never presented to a backend. Whose identity a backend sees is
// decided by the store spec and resolved by the SPIFFE runtime.
package spiffe

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	brokerpb "github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/identity"
)

const (
	// brokerMetadataKey is the metadata header each Broker API call must
	// carry, as required by the SPIFFE Broker Endpoint specification.
	brokerMetadataKey = "broker.spiffe.io"

	// workloadAPIWait bounds the startup wait for the controller's own
	// X509-SVID from the SPIFFE Workload API. When the Workload API is
	// unreachable within this window the controller fails to start
	// instead of running half-configured.
	workloadAPIWait = 30 * time.Second

	// fetchRetryCap bounds the total time a single JWT-SVID fetch spends
	// retrying transient broker errors.
	fetchRetryCap = 30 * time.Second

	// fetchAttemptTimeout bounds a single Broker API round trip.
	fetchAttemptTimeout = 10 * time.Second

	// retryBackoff is the initial backoff between fetch attempts. It
	// doubles up to retryBackoffMax while the total time stays under
	// fetchRetryCap.
	retryBackoff    = 100 * time.Millisecond
	retryBackoffMax = 2 * time.Second

	// maintenanceInterval is how often expired cache entries are pruned
	// and the controller SVID expiry gauge is refreshed.
	maintenanceInterval = time.Minute
)

// Config configures the Broker API client. The feature is enabled when
// the endpoint and at least one broker ID are set.
type Config struct {
	// BrokerEndpoint is the gRPC target of the Broker API endpoint, for
	// example "dns:///spire-agent.spire-system.svc:443".
	BrokerEndpoint string

	// BrokerIDs are the SPIFFE IDs, or ID prefixes ending with a slash,
	// that the broker server must present during the mTLS handshake.
	BrokerIDs []string

	// Log is the logger to use. Defaults to a discard logger.
	Log logr.Logger
}

// Broker owns the controller's X509Source and the single gRPC connection
// to the SPIFFE Broker API. It implements manager.Runnable: add it to the
// controller-runtime manager so the connection lifecycle follows the
// manager's.
type Broker struct {
	log        logr.Logger
	cfg        Config
	x509Source *workloadapi.X509Source
	conn       *grpc.ClientConn
	api        brokerpb.APIClient
	cache      *tokenCache
	sf         singleflight.Group
}

// New creates a Broker from the given configuration. It waits a bounded
// time for the controller's own X509-SVID from the SPIFFE Workload API
// (address taken from the SPIFFE_ENDPOINT_SOCKET environment variable,
// normally mounted through the SPIFFE CSI driver) and prepares the mTLS
// gRPC connection to the Broker API endpoint.
func New(cfg Config) (*Broker, error) {
	if strings.TrimSpace(cfg.BrokerEndpoint) == "" {
		return nil, errors.New("spiffe broker endpoint must not be empty")
	}
	if len(cfg.BrokerIDs) == 0 {
		return nil, errors.New("at least one spiffe broker id is required")
	}
	authorizer, err := authorizerForIDs(cfg.BrokerIDs)
	if err != nil {
		return nil, err
	}

	log := cfg.Log
	if log.GetSink() == nil {
		log = logr.Discard()
	}

	// Obtain the controller's own X509-SVID. go-spiffe keeps it rotated.
	// The SVID is only used for mTLS to the broker endpoint; it is never
	// presented to a backend.
	waitCtx, cancel := context.WithTimeout(context.Background(), workloadAPIWait)
	defer cancel()
	x509Source, err := workloadapi.NewX509Source(waitCtx)
	if err != nil {
		return nil, fmt.Errorf("could not obtain the controller's X509-SVID from the SPIFFE Workload API (is SPIFFE_ENDPOINT_SOCKET set and the socket mounted?): %w", err)
	}

	// One shared connection for the whole controller. No per-store
	// goroutines: FetchJWTSVID is unary.
	conn, err := grpc.NewClient(
		cfg.BrokerEndpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(
			tlsconfig.MTLSClientConfig(x509Source, x509Source, authorizer))),
	)
	if err != nil {
		_ = x509Source.Close()
		return nil, fmt.Errorf("could not create the spiffe broker api client for %q: %w", cfg.BrokerEndpoint, err)
	}

	registerMetrics()

	return &Broker{
		log:        log.WithName("spiffe").WithName("broker"),
		cfg:        cfg,
		x509Source: x509Source,
		conn:       conn,
		api:        brokerpb.NewAPIClient(conn),
		cache:      newTokenCache(),
	}, nil
}

// Start blocks until the context is done, then closes the Workload API
// source and the broker connection. It implements manager.Runnable.
func (b *Broker) Start(ctx context.Context) error {
	b.log.Info("started spiffe broker client",
		"endpoint", b.cfg.BrokerEndpoint,
		"brokerIDs", strings.Join(b.cfg.BrokerIDs, ","))

	ticker := time.NewTicker(maintenanceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return b.close()
		case <-ticker.C:
			b.observeMaintenance()
		}
	}
}

func (b *Broker) close() error {
	b.log.Info("stopping spiffe broker client")
	var errs []error
	if err := b.conn.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := b.x509Source.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (b *Broker) observeMaintenance() {
	if pruned := b.cache.pruneExpired(time.Now()); pruned > 0 {
		b.log.V(1).Info("pruned expired jwt-svid cache entries", "count", pruned)
	}
	brokerCacheEntries.WithLabelValues().Set(float64(b.cache.len()))
	if svid, err := b.x509Source.GetX509SVID(); err == nil {
		brokerControllerSVIDExpirySeconds.WithLabelValues().Set(float64(svid.Certificates[0].NotAfter.Unix()))
	}
}

// For returns an identity handle bound to one store object. The handle is
// hygiene, not a security boundary: providers share the controller's
// process. The runtime's authorization is the boundary today.
func (b *Broker) For(store esapi.GenericStore) identity.StoreIdentity {
	subj, err := subjectFromStore(store)
	if err != nil {
		b.log.Error(err, "cannot bind spiffe identity handle")
		return errorIdentity{err: err}
	}
	// Drop entries for previous incarnations of the same store: a new UID
	// is a new subject.
	if pruned := b.cache.pruneOlderUIDs(subj.cacheKey(nil)); pruned > 0 {
		b.log.V(1).Info("pruned jwt-svid cache entries for recreated store", "store", subj.cacheKey(nil).String(), "count", pruned)
	}
	return &storeHandle{broker: b, subj: subj}
}

// EvictStore drops all cached tokens for the given store coordinates. It
// is called when a store is deleted. It is safe to call on a nil Broker.
func (b *Broker) EvictStore(kind, namespace, name string) {
	if b == nil {
		return
	}
	resource, err := resourceForKind(kind)
	if err != nil {
		return
	}
	if evicted := b.cache.evictStore(storeGroup, resource, namespace, name); evicted > 0 {
		b.log.V(1).Info("evicted jwt-svid cache entries for deleted store",
			"kind", kind, "namespace", namespace, "name", name, "count", evicted)
	}
}

// storeHandle is a StoreIdentity bound to one store subject.
type storeHandle struct {
	broker *Broker
	subj   subject
}

// JWT returns a JWT-SVID for the bound store, served from cache when
// fresh. Concurrent misses for the same key result in a single broker
// call.
func (h *storeHandle) JWT(ctx context.Context, audiences []string) (identity.Token, error) {
	if len(audiences) == 0 {
		return identity.Token{}, errors.New("spiffe identity requires at least one audience")
	}
	key := h.subj.cacheKey(audiences)

	if tok, ok := h.broker.cache.get(key); ok {
		observeCacheHit(true)
		return identity.Token{Value: tok.token, ExpiresAt: tok.expiry}, nil
	}
	observeCacheHit(false)

	v, err, _ := h.broker.sf.Do(key.String(), func() (any, error) {
		// Re-check: another goroutine may have populated the cache while
		// we were waiting.
		if tok, ok := h.broker.cache.get(key); ok {
			observeCacheHit(true)
			return tok, nil
		}
		tok, err := h.broker.fetch(ctx, h.subj, audiences)
		if err != nil {
			// Do not leave a stale entry behind a permanent failure.
			if IsPermanentError(err) {
				h.broker.cache.delete(key)
			}
			return nil, err
		}
		h.broker.cache.set(key, tok)
		h.broker.log.V(1).Info("fetched jwt-svid for store",
			"store", key.String(), "spiffeID", tok.spiffeID,
			"expiry", tok.expiry.Format(time.RFC3339))
		return tok, nil
	})
	if err != nil {
		return identity.Token{}, err
	}
	tok, ok := v.(cachedToken)
	if !ok {
		return identity.Token{}, fmt.Errorf("spiffe broker returned unexpected cache value %T", v)
	}
	return identity.Token{Value: tok.token, ExpiresAt: tok.expiry}, nil
}

// errorIdentity fails every request with a fixed error. It is bound when
// a store object could not be turned into a broker subject.
type errorIdentity struct {
	err error
}

func (e errorIdentity) JWT(_ context.Context, _ []string) (identity.Token, error) {
	return identity.Token{}, e.err
}

// fetch calls FetchJWTSVID on the Broker API for the given subject,
// retrying transient errors with backoff under fetchRetryCap. Permanent
// errors are returned immediately.
func (b *Broker) fetch(ctx context.Context, subj subject, audiences []string) (cachedToken, error) {
	ref, err := subj.reference()
	if err != nil {
		return cachedToken{}, err
	}
	req := &brokerpb.FetchJWTSVIDRequest{
		Reference: ref,
		Audience:  audiences,
	}

	// The broker endpoint requires the broker metadata header on every
	// call.
	callCtx := metadata.AppendToOutgoingContext(ctx, brokerMetadataKey, "true")

	deadline := time.Now().Add(fetchRetryCap)
	if d, ok := callCtx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	start := time.Now()
	backoff := retryBackoff
	for {
		tok, err := b.fetchOnce(callCtx, req, deadline, audiences)
		if err == nil {
			observeFetch(nil, codes.OK, time.Since(start).Seconds())
			return tok, nil
		}
		if IsPermanentError(err) {
			var bErr *Error
			_ = errors.As(err, &bErr)
			code := codes.Unknown
			if bErr != nil {
				code = bErr.Code
			}
			observeFetch(err, code, time.Since(start).Seconds())
			b.log.V(1).Info("permanent error fetching jwt-svid",
				"store", subj.cacheKey(audiences).String(), "error", err.Error())
			return cachedToken{}, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			observeFetch(err, codes.Canceled, time.Since(start).Seconds())
			return cachedToken{}, newError(fmt.Errorf("spiffe broker fetch aborted: %w", ctxErr), false)
		}
		if remaining := time.Until(deadline); remaining <= 0 {
			observeFetch(err, codes.DeadlineExceeded, time.Since(start).Seconds())
			return cachedToken{}, err
		}
		b.log.V(1).Info("transient error fetching jwt-svid, retrying",
			"store", subj.cacheKey(audiences).String(), "error", err.Error(),
			"backoff", backoff.String())
		select {
		case <-ctx.Done():
			return cachedToken{}, newError(fmt.Errorf("spiffe broker fetch aborted: %w", ctx.Err()), false)
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > retryBackoffMax {
			backoff = retryBackoffMax
		}
	}
}

// fetchOnce performs one FetchJWTSVID round trip.
func (b *Broker) fetchOnce(ctx context.Context, req *brokerpb.FetchJWTSVIDRequest, deadline time.Time, audiences []string) (cachedToken, error) {
	timeout := fetchAttemptTimeout
	if remaining := time.Until(deadline); remaining < timeout {
		timeout = remaining
	}
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := b.api.FetchJWTSVID(attemptCtx, req)
	if err != nil {
		return cachedToken{}, newError(err, false)
	}
	return parseFetchResponse(resp, audiences)
}

// parseFetchResponse picks the issued SVID and parses its expiry.
func parseFetchResponse(resp *brokerpb.FetchJWTSVIDResponse, audiences []string) (cachedToken, error) {
	svids := resp.GetSvids()
	if len(svids) == 0 {
		return cachedToken{}, newError(errors.New("spiffe broker returned no jwt-svid"), true)
	}
	svid := svids[0]
	if svid.GetSvid() == "" {
		return cachedToken{}, newError(errors.New("spiffe broker returned an empty jwt-svid"), true)
	}
	// The token arrives over an mTLS channel we already trust, and the
	// backend (e.g. Vault) validates it fully. Parse insecurely to read
	// the subject and expiry for cache bookkeeping.
	parsed, err := jwtsvid.ParseInsecure(svid.GetSvid(), audiences)
	if err != nil {
		return cachedToken{}, newError(fmt.Errorf("could not parse jwt-svid: %w", err), true)
	}
	return cachedToken{
		token:    svid.GetSvid(),
		spiffeID: parsed.ID.String(),
		expiry:   parsed.Expiry,
	}, nil
}

// authorizerForIDs builds the server authorizer for the broker endpoint.
// Each ID is either an exact SPIFFE ID, or a prefix when it ends with a
// slash (SPIFFE IDs cannot end in a slash themselves).
func authorizerForIDs(ids []string) (tlsconfig.Authorizer, error) {
	if len(ids) == 0 {
		return nil, errors.New("at least one spiffe broker id is required")
	}
	var authorizers []tlsconfig.Authorizer
	for _, raw := range ids {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, errors.New("spiffe broker id must not be empty")
		}
		if before, ok := strings.CutSuffix(raw, "/"); ok {
			prefix, err := spiffeid.FromString(before)
			if err != nil {
				return nil, fmt.Errorf("invalid spiffe broker id prefix %q: %w", raw, err)
			}
			if prefix.Path() == "" {
				return nil, fmt.Errorf("invalid spiffe broker id prefix %q: a prefix must include a path segment", raw)
			}
			authorizers = append(authorizers, tlsconfig.AuthorizeIDPrefix(prefix))
			continue
		}
		id, err := spiffeid.FromString(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid spiffe broker id %q: %w", raw, err)
		}
		authorizers = append(authorizers, tlsconfig.AuthorizeID(id))
	}
	return func(actual spiffeid.ID, _ [][]*x509.Certificate) error {
		for _, a := range authorizers {
			if err := a(actual, nil); err == nil {
				return nil
			}
		}
		return fmt.Errorf("unexpected spiffe id %q on the broker endpoint", actual)
	}, nil
}
