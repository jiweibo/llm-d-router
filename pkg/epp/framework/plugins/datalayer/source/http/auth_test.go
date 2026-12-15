/*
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
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fwkdl "github.com/llm-d/llm-d-router/pkg/epp/framework/interface/datalayer"
	"github.com/llm-d/llm-d-router/pkg/epp/metrics"
)

func testTLSOptions(t *testing.T, server *httptest.Server) TLSOptions {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(path, cert, 0600))
	return TLSOptions{CACertPath: path}
}

func TestBearerRequiresVerifiedHTTPS(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-key")
	auth := WithAuth(&AuthConfig{Type: "bearer", TokenSource: TokenSource{TokenEnv: "TEST_TOKEN"}})
	for _, scheme := range []string{"http", "https"} {
		_, err := NewHTTPDataSource(scheme, "/", TLSOptions{SkipVerify: true}, "source", "test", io.ReadAll, auth)
		require.ErrorContains(t, err, "verified HTTPS")
	}
}

func TestBearerIsolation(t *testing.T) {
	t.Setenv("TEST_TOKEN_A", "key-a")
	t.Setenv("TEST_TOKEN_B", "key-b")
	var hits atomic.Int32
	serve := func(want string) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			switch r.URL.Path {
			case "/shared":
				assert.Equal(t, "Bearer key-b", r.Header.Get("Authorization"))
			case "/anonymous":
				assert.Empty(t, r.Header.Values("Authorization"))
			default:
				assert.Equal(t, []string{want}, r.Header.Values("Authorization"))
			}
		}))
		t.Cleanup(server.Close)
		return server
	}
	first, second := serve("Bearer key-a"), serve("Bearer key-b")
	a, b := first.Listener.Addr().String(), second.Listener.Addr().String()
	other := serve("").Listener.Addr().String()
	tlsOpts := testTLSOptions(t, first)
	tlsOpts.SkipVerify = true // The CA bundle enables verification.
	auth := &AuthConfig{Type: "bearer", Endpoints: map[string]TokenSource{
		a: {TokenEnv: "TEST_TOKEN_A"}, b: {TokenEnv: "TEST_TOKEN_B"},
	}}
	src, err := NewHTTPDataSource("https", "/models", tlsOpts, "test-isolation", "mapped", io.ReadAll, WithAuth(auth))
	require.NoError(t, err)
	shared, err := NewHTTPDataSource("https", "/shared", tlsOpts, "test-isolation", "shared", io.ReadAll,
		WithAuth(&AuthConfig{Type: "bearer", TokenSource: auth.Endpoints[b]}))
	require.NoError(t, err)
	anon, err := NewHTTPDataSource("https", "/anonymous", tlsOpts, "test-isolation", "anon", io.ReadAll)
	require.NoError(t, err)

	poll := func(s *HTTPDataSource[[]byte], host string) error {
		return s.Dispatch(t.Context(), fwkdl.NewEndpoint(&fwkdl.EndpointMetadata{MetricsHost: host}, fwkdl.NewMetrics()))
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { assert.NoError(t, poll(src, a)) })
		wg.Go(func() { assert.NoError(t, poll(src, b)) })
		wg.Go(func() { assert.NoError(t, poll(shared, a)) })
		wg.Go(func() { assert.NoError(t, poll(anon, a)) })
	}
	wg.Wait()
	counter := metrics.LlmdDataLayerAuthFailuresTotal.WithLabelValues("test-isolation", "unmapped_endpoint")
	before := testutil.ToFloat64(counter)
	require.ErrorContains(t, poll(src, other), "no credential")
	require.Equal(t, before+1, testutil.ToFloat64(counter))
	require.EqualValues(t, 20, hits.Load())
}

func TestBearerPollFailures(t *testing.T) {
	t.Setenv("TEST_TOKEN", "private-test-key")
	var targetHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetHits.Add(1)
	}))
	defer target.Close()
	var status atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status.Load() == http.StatusFound {
			w.Header().Set("Location", "/%zz/"+r.Header.Get("Authorization"))
		} else {
			w.Header().Set("Location", target.URL)
		}
		http.Error(w, r.Header.Get("Authorization"), int(status.Load()))
	}))
	defer server.Close()
	ep := fwkdl.NewEndpoint(&fwkdl.EndpointMetadata{MetricsHost: server.Listener.Addr().String()}, fwkdl.NewMetrics())
	parser := func(io.Reader) (int, error) {
		t.Fatal("unexpected parser call")
		return 0, nil
	}
	src, err := NewHTTPDataSource("https", "/", testTLSOptions(t, server), "test-failure", "test", parser,
		WithAuth(&AuthConfig{Type: "bearer", TokenSource: TokenSource{TokenEnv: "TEST_TOKEN"}}))
	require.NoError(t, err)
	ext := newStubExtractor("test")
	require.NoError(t, src.AppendExtractor(ext))
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTemporaryRedirect} {
		status.Store(int32(code))
		reason := strconv.Itoa(code)
		counter := metrics.LlmdDataLayerAuthFailuresTotal.WithLabelValues("test-failure", reason)
		before := testutil.ToFloat64(counter)
		err = src.Dispatch(t.Context(), ep)
		require.ErrorContains(t, err, reason)
		require.NotContains(t, err.Error(), "private-test-key")
		if code != http.StatusTemporaryRedirect {
			before++
		}
		require.Equal(t, before, testutil.ToFloat64(counter))
	}
	status.Store(http.StatusFound)
	err = src.Dispatch(t.Context(), ep)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private-test-key")
	require.Zero(t, ext.calls())
	require.Zero(t, targetHits.Load())
}

type authTransport func(*http.Request) (*http.Response, error)

func (f authTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBearerFileRotation(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	replace := func(t *testing.T, value string) {
		t.Helper()
		require.NoError(t, os.WriteFile(token+".tmp", []byte(value), 0600))
		require.NoError(t, os.Rename(token+".tmp", token))
	}
	replace(t, "key-a\n")
	synctest.Test(t, func(t *testing.T) {
		auth := &AuthConfig{Type: "bearer", Endpoints: map[string]TokenSource{"[::1]:8443": {TokenFile: token}}}
		src, err := NewHTTPDataSource("https", "/", TLSOptions{}, "test-rotation", "test", io.ReadAll,
			WithPortOverride(8443), WithAuth(auth))
		require.NoError(t, err)
		var headers []string
		src.client.(*client).Transport = authTransport(func(r *http.Request) (*http.Response, error) {
			headers = append(headers, r.Header.Get("Authorization"))
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		ep := fwkdl.NewEndpoint(&fwkdl.EndpointMetadata{Address: "::1", MetricsHost: "ignored:443"}, fwkdl.NewMetrics())
		poll := func() error {
			time.Sleep(time.Second)
			return src.Dispatch(t.Context(), ep)
		}
		counter := metrics.LlmdDataLayerAuthFailuresTotal.WithLabelValues("test-rotation", "credential_error")
		before := testutil.ToFloat64(counter)
		require.NoError(t, poll())
		replace(t, "key-b\r\n")
		require.NoError(t, poll())
		require.NoError(t, os.Remove(token))
		require.Error(t, poll())
		for _, invalid := range []string{"", "secret\ninjected", strings.Repeat("x", maxTokenBytes+1)} {
			replace(t, invalid)
			err := poll()
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret")
		}
		replace(t, "key-c")
		require.NoError(t, poll())
		require.Equal(t, []string{"Bearer key-a", "Bearer key-b", "Bearer key-c"}, headers)
		require.Equal(t, before+4, testutil.ToFloat64(counter))
	})
}
