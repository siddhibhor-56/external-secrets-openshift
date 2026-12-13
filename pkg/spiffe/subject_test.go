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

	brokerpb "github.com/spiffe/go-spiffe/v2/exp/proto/spiffe/broker"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

func secretStore(ns, name, uid string) *esapi.SecretStore {
	return &esapi.SecretStore{
		Kind: esapi.SecretStoreKind, APIVersion: esapi.SchemeGroupVersion.String(),
		Namespace: ns, Name: name, UID: types.UID(uid),
	}
}

func clusterSecretStore(name, uid string) *esapi.ClusterSecretStore {
	return &esapi.ClusterSecretStore{
		Kind: esapi.ClusterSecretStoreKind, APIVersion: esapi.SchemeGroupVersion.String(),
		Name: name, UID: types.UID(uid),
	}
}

func TestSubjectFromStore(t *testing.T) {
	subj, err := subjectFromStore(secretStore("team-a", "store", "uid-1"))
	require.NoError(t, err)
	assert.Equal(t, "external-secrets.io", subj.Group)
	assert.Equal(t, "secretstores", subj.Resource)
	assert.Equal(t, "team-a", subj.Namespace)
	assert.Equal(t, "store", subj.Name)
	assert.Equal(t, types.UID("uid-1"), subj.UID)

	subj, err = subjectFromStore(clusterSecretStore("cluster", "uid-2"))
	require.NoError(t, err)
	assert.Equal(t, "clustersecretstores", subj.Resource)
	assert.Empty(t, subj.Namespace, "cluster-scoped stores carry an empty namespace")

	_, err = subjectFromStore(nil)
	assert.Error(t, err)
}

func TestReferenceEncoding(t *testing.T) {
	ref, err := subjectFromStore(secretStore("team-a", "store", "uid-1"))
	require.NoError(t, err)
	wr, err := ref.reference()
	require.NoError(t, err)

	k8sRef := &brokerpb.KubernetesObjectReference{}
	require.NoError(t, wr.Reference.UnmarshalTo(k8sRef))
	assert.Equal(t, "secretstores", k8sRef.Type.Plural)
	assert.Equal(t, "external-secrets.io", k8sRef.Type.Group)
	assert.Equal(t, "team-a", k8sRef.Key.Namespace)
	assert.Equal(t, "store", k8sRef.Key.Name)
	assert.Equal(t, "uid-1", k8sRef.Uid)

	// ClusterSecretStore: empty namespace in the key.
	ref, err = subjectFromStore(clusterSecretStore("cluster", "uid-2"))
	require.NoError(t, err)
	wr, err = ref.reference()
	require.NoError(t, err)
	k8sRef = &brokerpb.KubernetesObjectReference{}
	require.NoError(t, wr.Reference.UnmarshalTo(k8sRef))
	assert.Equal(t, "clustersecretstores", k8sRef.Type.Plural)
	assert.Empty(t, k8sRef.Key.Namespace)
	assert.Equal(t, "cluster", k8sRef.Key.Name)
	assert.Equal(t, "uid-2", k8sRef.Uid)
}

func TestReferenceRequiresNameAndUID(t *testing.T) {
	_, err := subjectFromStore(secretStore("ns", "no-uid", ""))
	require.NoError(t, err)

	// A store without UID cannot be referenced: the runtime verifies
	// name and UID match.
	subj, err := subjectFromStore(secretStore("ns", "name", ""))
	require.NoError(t, err)
	_, err = subj.reference()
	assert.Error(t, err)

	subj, err = subjectFromStore(secretStore("ns", "", "uid"))
	require.NoError(t, err)
	_, err = subj.reference()
	assert.Error(t, err)
}

func TestResourceForKind(t *testing.T) {
	assert.Equal(t, "secretstores", mustResource(t, esapi.SecretStoreKind))
	assert.Equal(t, "clustersecretstores", mustResource(t, esapi.ClusterSecretStoreKind))
	_, err := resourceForKind("Widget")
	assert.Error(t, err)
}

func mustResource(t *testing.T, kind string) string {
	t.Helper()
	res, err := resourceForKind(kind)
	require.NoError(t, err)
	return res
}
