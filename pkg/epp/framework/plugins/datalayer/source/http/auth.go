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
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AuthConfig selects one shared credential or a strict host:port mapping.
type AuthConfig struct {
	Type string `json:"type"`
	TokenSource
	Endpoints map[string]TokenSource `json:"endpoints,omitempty"`
}

// TokenSource references one environment variable or an absolute file path.
type TokenSource struct {
	TokenEnv  string `json:"tokenEnv,omitempty"`
	TokenFile string `json:"tokenFile,omitempty"`
}

// WithAuth configures authentication for this source's outbound polls.
func WithAuth(cfg *AuthConfig) Option {
	return func(o *options) { o.auth = cfg }
}

type bearerAuth struct {
	shared    *bearerToken
	endpoints map[string]*bearerToken
}

func newBearerAuth(cfg *AuthConfig) (*bearerAuth, error) {
	if cfg.Type != "bearer" {
		return nil, errors.New("auth.type must be bearer")
	}
	if cfg.Endpoints == nil {
		token, err := newBearerToken(cfg.TokenSource)
		if err != nil {
			return nil, err
		}
		return &bearerAuth{shared: token}, nil
	}
	if len(cfg.Endpoints) == 0 || cfg.TokenSource != (TokenSource{}) {
		return nil, errors.New("auth.endpoints requires a non-empty mapping without a shared token")
	}
	auth := &bearerAuth{endpoints: make(map[string]*bearerToken, len(cfg.Endpoints))}
	for host, ref := range cfg.Endpoints {
		u, err := url.Parse("https://" + host)
		if err != nil || u.Host != host || u.Hostname() == "" {
			return nil, errors.New("auth.endpoints keys must be host:port")
		}
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return nil, errors.New("auth.endpoints requires a port between 1 and 65535")
		}
		token, err := newBearerToken(ref)
		if err != nil {
			return nil, fmt.Errorf("auth.endpoints[%s]: %w", host, err)
		}
		auth.endpoints[host] = token
	}
	return auth, nil
}

// RFC 6750 section 2.1.
var bearerPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

const (
	bearerPrefix  = "Bearer "
	maxTokenBytes = 16 << 10
)

type bearerToken struct {
	path      string
	mu        sync.Mutex
	header    string
	err       error
	refreshAt time.Time
}

func newBearerToken(ref TokenSource) (*bearerToken, error) {
	if (ref.TokenEnv == "") == (ref.TokenFile == "") {
		return nil, errors.New("auth requires exactly one of tokenEnv or tokenFile")
	}
	if ref.TokenEnv != "" {
		token := os.Getenv(ref.TokenEnv)
		if len(token) > maxTokenBytes || !bearerPattern.MatchString(token) {
			return nil, errors.New("auth.tokenEnv is missing or contains an invalid bearer token")
		}
		return &bearerToken{header: bearerPrefix + token}, nil
	}
	if !filepath.IsAbs(ref.TokenFile) {
		return nil, errors.New("auth.tokenFile must be an absolute path")
	}
	t := &bearerToken{path: ref.TokenFile}
	if _, err := t.value(); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *bearerToken) value() (string, error) {
	if t.path == "" {
		return t.header, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// Bound file reads across concurrent polls. A failed refresh clears the cached header.
	if now := time.Now(); !now.Before(t.refreshAt) {
		t.header, t.err = readBearerFile(t.path)
		t.refreshAt = now.Add(time.Second)
	}
	return t.header, t.err
}

func readBearerFile(path string) (string, error) {
	f, err := os.Open(path) //#nosec -- operator-configured absolute tokenFile path
	if err != nil {
		return "", errors.New("cannot open auth.tokenFile")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+3))
	if err != nil {
		return "", errors.New("cannot read auth.tokenFile")
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if len(token) > maxTokenBytes || !bearerPattern.MatchString(token) {
		return "", errors.New("auth.tokenFile contains an invalid bearer token")
	}
	return bearerPrefix + token, nil
}
