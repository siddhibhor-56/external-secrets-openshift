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
	"sync"
	"time"
)

// minTokenBuffer is the minimum remaining lifetime a cached JWT-SVID must
// have to be served without a refresh. It matches MinTokenBuffer in
// runtime/oidc.
const minTokenBuffer = 60 * time.Second

// cachedToken is a JWT-SVID stored in the token cache.
type cachedToken struct {
	// token is the encoded JWT-SVID.
	token string
	// spiffeID is the SPIFFE ID of the issued SVID, kept for logging.
	spiffeID string
	// expiry is the time at which the SVID stops being valid.
	expiry time.Time
}

// tokenCache is an in-memory JWT-SVID cache. Nothing is written to a
// Secret or to disk.
//
// The key includes the full store reference and the audiences, so two
// stores never share an entry, even when the SPIFFE runtime issues the
// same SPIFFE ID for both.
type tokenCache struct {
	mu      sync.RWMutex
	entries map[cacheKey]cachedToken
}

func newTokenCache() *tokenCache {
	return &tokenCache{entries: make(map[cacheKey]cachedToken)}
}

// get returns the cached token for the key when it is still fresh enough,
// i.e. when more than minTokenBuffer of its lifetime remains.
func (c *tokenCache) get(k cacheKey) (cachedToken, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	tok, ok := c.entries[k]
	if !ok {
		return cachedToken{}, false
	}
	if time.Until(tok.expiry) <= minTokenBuffer {
		return cachedToken{}, false
	}
	return tok, true
}

// set stores a token under the key.
func (c *tokenCache) set(k cacheKey, tok cachedToken) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[k] = tok
}

// delete removes the entry for the key.
func (c *tokenCache) delete(k cacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, k)
}

// evictStore removes all entries for the given store coordinates,
// regardless of UID or audiences. It is called when a store is deleted.
func (c *tokenCache) evictStore(group, resource, namespace, name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	evicted := 0
	for k := range c.entries {
		if k.group == group && k.resource == resource &&
			k.namespace == namespace && k.name == name {
			delete(c.entries, k)
			evicted++
		}
	}
	return evicted
}

// pruneOlderUIDs removes entries that point at the same store coordinates
// but a different UID, e.g. after the store object was recreated. The
// current key is kept.
func (c *tokenCache) pruneOlderUIDs(k cacheKey) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	pruned := 0
	for e := range c.entries {
		if e.group == k.group && e.resource == k.resource &&
			e.namespace == k.namespace && e.name == k.name && e.uid != k.uid {
			delete(c.entries, e)
			pruned++
		}
	}
	return pruned
}

// pruneExpired removes entries whose token has fully expired.
func (c *tokenCache) pruneExpired(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	pruned := 0
	for k, tok := range c.entries {
		if !now.Before(tok.expiry) {
			delete(c.entries, k)
			pruned++
		}
	}
	return pruned
}

// len returns the number of entries, including stale ones.
func (c *tokenCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
