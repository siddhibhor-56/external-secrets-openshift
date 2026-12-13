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

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	// spiffeSubsystem is the subsystem name for SPIFFE broker metrics.
	spiffeSubsystem = "spiffe"

	labelResult = "result"
	labelCode   = "code"
)

var registerMetricsOnce sync.Once

var (
	brokerFetchesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Subsystem: spiffeSubsystem,
		Name:      "broker_fetches_total",
		Help:      "Number of JWT-SVID fetches from the SPIFFE Broker API",
	}, []string{labelResult, labelCode})

	brokerFetchDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Subsystem: spiffeSubsystem,
		Name:      "broker_fetch_duration_seconds",
		Help:      "Duration of JWT-SVID fetches from the SPIFFE Broker API",
	}, []string{labelResult})

	brokerCacheTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Subsystem: spiffeSubsystem,
		Name:      "broker_cache_total",
		Help:      "Number of JWT-SVID cache lookups",
	}, []string{labelResult})

	// brokerControllerSVIDExpirySeconds is the unix timestamp at which
	// the controller's own X509-SVID expires.
	brokerControllerSVIDExpirySeconds = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Subsystem: spiffeSubsystem,
		Name:      "broker_controller_svid_expiry_seconds",
		Help:      "Unix timestamp at which the controller's own X509-SVID expires",
	}, nil)

	brokerCacheEntries = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Subsystem: spiffeSubsystem,
		Name:      "broker_cache_entries",
		Help:      "Number of JWT-SVID cache entries",
	}, nil)
)

// registerMetrics registers the broker metrics once, on the
// controller-runtime registry shared by the operator.
func registerMetrics() {
	registerMetricsOnce.Do(func() {
		metrics.Registry.MustRegister(
			brokerFetchesTotal,
			brokerFetchDuration,
			brokerCacheTotal,
			brokerControllerSVIDExpirySeconds,
			brokerCacheEntries,
		)
	})
}

func observeCacheHit(hit bool) {
	result := "miss"
	if hit {
		result = "hit"
	}
	brokerCacheTotal.WithLabelValues(result).Inc()
}

func observeFetch(err error, code codes.Code, seconds float64) {
	result := "success"
	if err != nil {
		result = "error"
	}
	brokerFetchesTotal.WithLabelValues(result, code.String()).Inc()
	brokerFetchDuration.WithLabelValues(result).Observe(seconds)
}
