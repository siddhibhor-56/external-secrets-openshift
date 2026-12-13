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
	"fmt"
	"sort"
	"strings"

	brokerpb "github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"google.golang.org/protobuf/types/known/anypb"
	"k8s.io/apimachinery/pkg/types"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

const (
	// storeGroup is the API group of the store resources.
	storeGroup = esapi.Group

	// secretStoresResource is the plural resource name of SecretStore.
	secretStoresResource = "secretstores"
	// clusterSecretStoresResource is the plural resource name of
	// ClusterSecretStore.
	clusterSecretStoresResource = "clustersecretstores"
)

// subject identifies the Kubernetes object a JWT-SVID is issued for. It is
// private to core: providers cannot construct one, they only receive a
// handle bound by the client manager.
type subject struct {
	Group     string
	Resource  string
	Namespace string
	Name      string
	UID       types.UID
}

// resourceForKind maps a store kind to its plural resource name.
func resourceForKind(kind string) (string, error) {
	switch kind {
	case esapi.SecretStoreKind:
		return secretStoresResource, nil
	case esapi.ClusterSecretStoreKind:
		return clusterSecretStoresResource, nil
	default:
		return "", fmt.Errorf("unsupported store kind %q for spiffe identity", kind)
	}
}

// subjectFromStore builds the broker subject for a SecretStore or
// ClusterSecretStore. ClusterSecretStores have an empty namespace, as the
// reference requires for cluster-scoped resources.
func subjectFromStore(store esapi.GenericStore) (subject, error) {
	if store == nil {
		return subject{}, fmt.Errorf("nil store cannot have a spiffe identity")
	}
	resource, err := resourceForKind(store.GetKind())
	if err != nil {
		return subject{}, err
	}
	return subject{
		Group:     storeGroup,
		Resource:  resource,
		Namespace: store.GetNamespace(),
		Name:      store.GetName(),
		UID:       store.GetUID(),
	}, nil
}

// reference encodes the subject as a Broker API KubernetesObjectReference
// wrapped in a WorkloadReference.
func (s subject) reference() (*brokerpb.WorkloadReference, error) {
	if s.Name == "" || s.UID == "" {
		return nil, fmt.Errorf("spiffe subject for %s/%s is incomplete: name and UID are required", s.Resource, s.Namespace)
	}
	k8sRef := &brokerpb.KubernetesObjectReference{
		Type: &brokerpb.KubernetesObjectType{
			Plural: s.Resource,
			Group:  s.Group,
		},
		Key: &brokerpb.KubernetesObjectKey{
			Namespace: s.Namespace,
			Name:      s.Name,
		},
		Uid: string(s.UID),
	}
	packed, err := anypb.New(k8sRef)
	if err != nil {
		return nil, fmt.Errorf("could not encode kubernetes object reference: %w", err)
	}
	return &brokerpb.WorkloadReference{Reference: packed}, nil
}

// cacheKey is the cache identity of one fetch. Audiences are part of the
// key, normalized by sorting, so request order does not matter.
type cacheKey struct {
	group     string
	resource  string
	namespace string
	name      string
	uid       string
	audiences string
}

func (s subject) cacheKey(audiences []string) cacheKey {
	return cacheKey{
		group:     s.Group,
		resource:  s.Resource,
		namespace: s.Namespace,
		name:      s.Name,
		uid:       string(s.UID),
		audiences: normalizeAudiences(audiences),
	}
}

// String renders the key for logs and singleflight.
func (k cacheKey) String() string {
	var b strings.Builder
	b.WriteString(k.group)
	b.WriteByte('/')
	b.WriteString(k.resource)
	b.WriteByte('/')
	if k.namespace != "" {
		b.WriteString(k.namespace)
		b.WriteByte('/')
	}
	b.WriteString(k.name)
	b.WriteByte('/')
	b.WriteString(k.uid)
	if k.audiences != "" {
		b.WriteString("?audiences=")
		b.WriteString(k.audiences)
	}
	return b.String()
}

// normalizeAudiences returns a stable representation of the audience list:
// sorted, deduplicated and comma-joined.
func normalizeAudiences(audiences []string) string {
	if len(audiences) == 0 {
		return ""
	}
	sorted := make([]string, 0, len(audiences))
	seen := make(map[string]struct{}, len(audiences))
	for _, a := range audiences {
		if a == "" {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		sorted = append(sorted, a)
	}
	sort.Strings(sorted)
	return strings.Join(sorted, ",")
}
