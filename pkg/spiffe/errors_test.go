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
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/identity"
)

func TestNewErrorClassification(t *testing.T) {
	for _, c := range []codes.Code{
		codes.PermissionDenied,
		codes.NotFound,
		codes.InvalidArgument,
		codes.Unauthenticated,
		codes.Unimplemented,
	} {
		err := newError(status.Error(c, "boom"), false)
		assert.True(t, IsPermanentError(err), "%s must be permanent", c)
	}

	for _, c := range []codes.Code{
		codes.Unavailable,
		codes.Internal,
		codes.DeadlineExceeded,
		codes.ResourceExhausted,
		codes.Unknown,
	} {
		err := newError(status.Error(c, "boom"), false)
		assert.False(t, IsPermanentError(err), "%s must be transient", c)
	}
}

func TestNewErrorCarriesCodeAndMessage(t *testing.T) {
	err := newError(status.Error(codes.PermissionDenied, "not entitled"), false)
	assert.Equal(t, codes.PermissionDenied, err.Code)
	assert.Equal(t, "not entitled", err.Msg)
	assert.Contains(t, err.Error(), "PermissionDenied")
	assert.Contains(t, err.Error(), "not entitled")

	// Wrapped errors keep working with errors.As/Is.
	wrapped := fmt.Errorf("could not get provider client: %w", err)
	var target *Error
	assert.True(t, errors.As(wrapped, &target))
	assert.Equal(t, codes.PermissionDenied, target.Code)
}

func TestStoreConditionReason(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		want    string
		wantMsg string
		wantOK  bool
	}{
		{
			name:    "not configured",
			err:     fmt.Errorf("could not get provider client: %w", identity.ErrNotConfigured),
			want:    esapi.ReasonSPIFFENotConfigured,
			wantMsg: notConfiguredMessage,
			wantOK:  true,
		},
		{
			name:    "permission denied",
			err:     newError(status.Error(codes.PermissionDenied, "nope"), false),
			want:    esapi.ReasonSPIFFEPermissionDenied,
			wantMsg: "spiffe broker api: PermissionDenied: nope",
			wantOK:  true,
		},
		{
			name:    "not found",
			err:     newError(status.Error(codes.NotFound, "no such store"), false),
			want:    esapi.ReasonSPIFFEPermissionDenied,
			wantMsg: "spiffe broker api: NotFound: no such store",
			wantOK:  true,
		},
		{
			name:    "broker unavailable",
			err:     newError(status.Error(codes.Unavailable, "down"), false),
			want:    esapi.ReasonSPIFFEBrokerUnavailable,
			wantMsg: "spiffe broker api: Unavailable: down",
			wantOK:  true,
		},
		{
			name:    "unimplemented",
			err:     newError(status.Error(codes.Unimplemented, "old broker"), false),
			want:    esapi.ReasonSPIFFEBrokerUnavailable,
			wantMsg: "spiffe broker api: Unimplemented: old broker",
			wantOK:  true,
		},
		{
			name:   "unrelated error",
			err:    errors.New("some provider problem"),
			want:   "",
			wantOK: false,
		},
		{
			name:   "nil error",
			err:    nil,
			want:   "",
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, msg, ok := StoreConditionReason(tt.err)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.Equal(t, tt.wantMsg, msg)
			} else {
				assert.Empty(t, msg)
			}
		})
	}
}

func TestStoreConditionReasonTruncatesLongMessages(t *testing.T) {
	long := strings.Repeat("x", maxConditionMessageLength+100)
	_, msg, ok := StoreConditionReason(newError(status.Error(codes.PermissionDenied, long), false))
	require.True(t, ok)
	assert.Len(t, []rune(msg), maxConditionMessageLength)
	assert.True(t, strings.HasSuffix(msg, "..."), "truncated message must end with the marker")
}
