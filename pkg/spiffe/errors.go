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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	esapi "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/identity"
)

// permanentCodes are the gRPC status codes that are returned to the caller
// immediately, without retrying. Everything else is treated as transient
// and retried with backoff.
var permanentCodes = map[codes.Code]struct{}{
	codes.PermissionDenied: {},
	codes.NotFound:         {},
	codes.InvalidArgument:  {},
	codes.Unauthenticated:  {},
	codes.Unimplemented:    {},
}

// Error marks an error as originating from the SPIFFE Broker API client.
// It preserves the gRPC status code so callers can classify the failure
// and pick a SecretStore condition reason.
type Error struct {
	// Code is the gRPC status code of the failure.
	Code codes.Code
	// Permanent is true when the failure must not be retried.
	Permanent bool
	// Msg is the broker's message, when one was received.
	Msg string
	// Err is the underlying cause.
	Err error
}

func (e *Error) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("spiffe broker api: %s: %s", e.Code, e.Msg)
	}
	return fmt.Sprintf("spiffe broker api: %s", e.Code)
}

func (e *Error) Unwrap() error { return e.Err }

// IsPermanentError reports whether the broker failure must not be retried.
func IsPermanentError(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Permanent
}

// newError classifies a gRPC error returned by the Broker API.
func newError(err error, permanentFallback bool) *Error {
	e := &Error{Err: err}
	if st, ok := status.FromError(err); ok {
		e.Code = st.Code()
		e.Msg = st.Message()
	} else {
		e.Code = codes.Unknown
		e.Msg = err.Error()
	}
	if _, ok := permanentCodes[e.Code]; ok {
		e.Permanent = true
	} else {
		e.Permanent = permanentFallback
	}
	return e
}

// maxConditionMessageLength caps how much of a broker message reaches a
// store condition, mirroring ctrlutil.MaxConditionMessageLength.
const maxConditionMessageLength = 256

// notConfiguredMessage is the store condition message used when a store
// requests a SPIFFE identity but the controller is not configured for it.
const notConfiguredMessage = "the store requests a SPIFFE identity but the controller is not configured with the SPIFFE Broker API (start it with --experimental-enable-spiffe-broker, --spiffe-broker-endpoint and --spiffe-broker-id)"

// StoreConditionReason maps an error returned while obtaining a store
// identity to a SecretStore condition reason and a condition message.
//
// The message is safe to publish in a status condition: it is composed by
// ESO itself, either from the mTLS-protected Broker API or from fixed
// controller sentences, never from provider payloads. It returns false
// when the error is unrelated to the SPIFFE Broker API, so callers can
// keep their default reason.
func StoreConditionReason(err error) (reason, message string, ok bool) {
	if err == nil {
		return "", "", false
	}
	if errors.Is(err, identity.ErrNotConfigured) {
		return esapi.ReasonSPIFFENotConfigured, notConfiguredMessage, true
	}
	var e *Error
	if !errors.As(err, &e) {
		return "", "", false
	}
	if e.Code == codes.PermissionDenied || e.Code == codes.NotFound {
		return esapi.ReasonSPIFFEPermissionDenied, truncateMessage(e.Error()), true
	}
	return esapi.ReasonSPIFFEBrokerUnavailable, truncateMessage(e.Error()), true
}

// truncateMessage shortens msg to at most maxConditionMessageLength runes.
func truncateMessage(msg string) string {
	const marker = "..."
	runes := []rune(msg)
	if len(runes) <= maxConditionMessageLength {
		return msg
	}
	return string(runes[:maxConditionMessageLength-len(marker)]) + marker
}
