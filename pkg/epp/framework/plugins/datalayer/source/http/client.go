/*
Copyright 2025 The Kubernetes Authors.
Copyright 2026 The llm-d Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/llm-d/llm-d-router/pkg/epp/metrics"
)

// Client is an interface for retrieving the data from an endpoint URL.
type Client interface {
	Get(ctx context.Context, target *url.URL, ep Addressable, parser func(io.Reader) (any, error)) (any, error)
}

// Addressable supports getting an IP address and a namespaced name.
type Addressable interface {
	GetIPAddress() string
	GetNodeAddress() string
	GetPort() string
	GetMetricsHost() string
	GetID() types.NamespacedName
}

const (
	// the maximum idle connection count is shared by all endpoints. The value is
	// set high to ensure the number of idle connection is above the expected
	// endpoint count. Setting it too low would cause thrashing of the idle connection
	// pool and incur higher overheads for every GET (e.g., socket initiation, certificate
	// exchange, connections in timed wait state, etc.).
	maxIdleConnections = 5000
	maxIdleTime        = 10 * time.Second // once an endpoint goes down, allow closing.
	timeout            = 10 * time.Second // mostly guard against unresponsive endpoints.
	// allow some grace when connections are not made idle immediately (e.g., parsing
	// and updating might take some time). This allows maintaining up to two idle connections
	// per endpoint (defined as scheme://host:port).
	maxIdleConnsPerHost = 2
	// net/http can continue establishing a connection after Dispatch cancels its poll.
	dialTimeout         = 5 * time.Second
	tlsHandshakeTimeout = 5 * time.Second
)

var (
	baseDialer = &net.Dialer{Timeout: dialTimeout}

	baseTransport = &http.Transport{
		MaxIdleConns:        maxIdleConnections,
		MaxIdleConnsPerHost: maxIdleConnsPerHost,
		IdleConnTimeout:     maxIdleTime,
		DialContext:         baseDialer.DialContext,
		TLSHandshakeTimeout: tlsHandshakeTimeout,
	}
)

type client struct {
	http.Client
	sourceType string
	auth       *bearerAuth
}

func (cl *client) Get(ctx context.Context, target *url.URL, ep Addressable,
	parser func(io.Reader) (any, error)) (any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}
	if cl.auth != nil {
		token := cl.auth.shared
		if token == nil {
			token = cl.auth.endpoints[req.URL.Host]
			if token == nil {
				metrics.RecordDataLayerAuthFailure(cl.sourceType, "unmapped_endpoint")
				return nil, fmt.Errorf("no credential for endpoint %s", ep.GetID())
			}
		}
		value, err := token.value()
		if err != nil {
			metrics.RecordDataLayerAuthFailure(cl.sourceType, "credential_error")
			return nil, err
		}
		req.Header.Set("Authorization", value)
	}
	resp, err := cl.Do(req) //#nosec -- target URL is constructed from operator endpoint metadata
	if err != nil {
		return nil, fmt.Errorf("failed to fetch data from %s: %w", ep.GetID(), redactBearerError(req, err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		metrics.RecordDataLayerAuthFailure(cl.sourceType, strconv.Itoa(resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code from %s: %v", ep.GetID(), resp.StatusCode)
	}

	data, err := parser(resp.Body)
	return data, redactBearerError(req, err)
}

// A malformed Location or a parser error can quote a token echoed by the server.
func redactBearerError(req *http.Request, err error) error {
	if err != nil {
		if token, ok := strings.CutPrefix(req.Header.Get("Authorization"), bearerPrefix); ok && strings.Contains(err.Error(), token) {
			return errors.New("authenticated poll failed (details redacted)")
		}
	}
	return err
}
