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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func storeKey(ns, name, uid string) cacheKey {
	return cacheKey{
		group:     "external-secrets.io",
		resource:  "secretstores",
		namespace: ns,
		name:      name,
		uid:       uid,
		audiences: "vault",
	}
}

func TestTokenCacheGetSet(t *testing.T) {
	c := newTokenCache()
	k := storeKey("team-a", "store", "uid-1")

	_, ok := c.get(k)
	assert.False(t, ok, "empty cache must miss")

	now := time.Now()
	c.set(k, cachedToken{token: "tok", spiffeID: "spiffe://example.org/store", expiry: now.Add(time.Hour)})

	got, ok := c.get(k)
	assert.True(t, ok)
	assert.Equal(t, "tok", got.token)
	assert.Equal(t, 1, c.len())
}

func TestTokenCacheRefreshBuffer(t *testing.T) {
	c := newTokenCache()
	k := storeKey("team-a", "store", "uid-1")

	// A token with exactly the minimum buffer left is not served: it is
	// due for a refresh.
	c.set(k, cachedToken{token: "stale", expiry: time.Now().Add(minTokenBuffer)})
	_, ok := c.get(k)
	assert.False(t, ok, "token within the refresh buffer must not be served")

	// Slightly more than the buffer is served.
	c.set(k, cachedToken{token: "fresh", expiry: time.Now().Add(minTokenBuffer + time.Second)})
	got, ok := c.get(k)
	assert.True(t, ok)
	assert.Equal(t, "fresh", got.token)

	// Fully expired tokens are not served.
	c.set(k, cachedToken{token: "expired", expiry: time.Now().Add(-time.Minute)})
	_, ok = c.get(k)
	assert.False(t, ok)
}

func TestTokenCacheKeying(t *testing.T) {
	c := newTokenCache()
	base := storeKey("team-a", "store", "uid-1")
	c.set(base, cachedToken{token: "base", expiry: time.Now().Add(time.Hour)})

	// Different UID: another subject.
	otherUID := storeKey("team-a", "store", "uid-2")
	_, ok := c.get(otherUID)
	assert.False(t, ok, "a different UID is a different subject")

	// Different audiences: another entry.
	otherAud := base
	otherAud.audiences = "other"
	_, ok = c.get(otherAud)
	assert.False(t, ok, "different audiences are different entries")

	// Same store, reordered audiences: same entry.
	reordered := base
	reordered.audiences = normalizeAudiences([]string{"vault"})
	_, ok = c.get(reordered)
	assert.True(t, ok, "normalized audiences must hit the same entry")
}

func TestTokenCacheEvictStore(t *testing.T) {
	c := newTokenCache()
	for _, uid := range []string{"uid-1", "uid-2"} {
		k := storeKey("team-a", "store", uid)
		c.set(k, cachedToken{token: "tok", expiry: time.Now().Add(time.Hour)})
	}
	otherNS := storeKey("team-b", "store", "uid-1")
	otherName := storeKey("team-a", "other", "uid-1")
	cluster := storeKey("", "store", "uid-1")
	cluster.resource = "clustersecretstores"
	for _, k := range []cacheKey{otherNS, otherName, cluster} {
		c.set(k, cachedToken{token: "tok", expiry: time.Now().Add(time.Hour)})
	}

	evicted := c.evictStore("external-secrets.io", "secretstores", "team-a", "store")
	assert.Equal(t, 2, evicted)
	assert.Equal(t, 3, c.len(), "unrelated entries must survive")
	_, ok := c.get(storeKey("team-a", "store", "uid-1"))
	assert.False(t, ok)
}

func TestTokenCachePruneOlderUIDs(t *testing.T) {
	c := newTokenCache()
	current := storeKey("team-a", "store", "uid-2")
	stale := storeKey("team-a", "store", "uid-1")
	otherStore := storeKey("team-a", "other", "uid-1")
	for _, k := range []cacheKey{current, stale, otherStore} {
		c.set(k, cachedToken{token: "tok", expiry: time.Now().Add(time.Hour)})
	}

	pruned := c.pruneOlderUIDs(current)
	assert.Equal(t, 1, pruned)
	_, ok := c.get(stale)
	assert.False(t, ok, "entries for a previous incarnation must be pruned")
	_, ok = c.get(current)
	assert.True(t, ok)
	_, ok = c.get(otherStore)
	assert.True(t, ok)
}

func TestTokenCachePruneExpired(t *testing.T) {
	c := newTokenCache()
	fresh := storeKey("ns", "a", "uid")
	expired := storeKey("ns", "b", "uid")
	c.set(fresh, cachedToken{token: "t", expiry: time.Now().Add(time.Hour)})
	c.set(expired, cachedToken{token: "t", expiry: time.Now().Add(-time.Minute)})

	pruned := c.pruneExpired(time.Now())
	assert.Equal(t, 1, pruned)
	_, ok := c.get(fresh)
	assert.True(t, ok)
	_, ok = c.get(expired)
	assert.False(t, ok)
}

func TestNormalizeAudiences(t *testing.T) {
	assert.Empty(t, normalizeAudiences(nil))
	assert.Empty(t, normalizeAudiences([]string{"", ""}))
	assert.Equal(t, "a,b", normalizeAudiences([]string{"b", "a", "b", "a"}))
	assert.Equal(t, "vault", normalizeAudiences([]string{"vault"}))
	// Order-insensitive: same input in another order yields the same key.
	assert.Equal(t,
		normalizeAudiences([]string{"vault", "sts"}),
		normalizeAudiences([]string{"sts", "vault"}),
	)
}
