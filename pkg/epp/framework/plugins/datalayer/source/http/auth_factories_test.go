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

package http_test

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	fwkplugin "github.com/llm-d/llm-d-router/pkg/epp/framework/interface/plugin"
	"github.com/llm-d/llm-d-router/pkg/epp/framework/plugins/datalayer/source/dcgm"
	"github.com/llm-d/llm-d-router/pkg/epp/framework/plugins/datalayer/source/metrics"
	"github.com/llm-d/llm-d-router/pkg/epp/framework/plugins/datalayer/source/models"
)

func TestBearerAuthFactories(t *testing.T) {
	const params = `{"scheme":"https","insecureSkipVerify":false,"auth":{"type":"bearer","tokenEnv":"TEST_EPP_TOKEN"}}`
	for name, factory := range map[string]fwkplugin.FactoryFunc{
		models.ModelsDataSourceType:               models.ModelDataSourceFactory,
		metrics.MetricsDataSourceType:             metrics.MetricsDataSourceFactory,
		metrics.MultiClusterMetricsDataSourceType: metrics.MultiClusterMetricsDataSourceFactory,
		dcgm.DCGMDataSourceType:                   dcgm.DCGMDataSourceFactory,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("TEST_EPP_TOKEN", "synthetic.key")
			_, err := factory(name, fwkplugin.StrictDecoder(json.RawMessage(params)), nil)
			require.NoError(t, err)

			t.Setenv("TEST_EPP_TOKEN", "")
			_, err = factory(name, fwkplugin.StrictDecoder(json.RawMessage(params)), nil)
			require.ErrorContains(t, err, "tokenEnv")
		})
	}
}

func TestInvalidBearerConfig(t *testing.T) {
	t.Setenv("TEST_EPP_TOKEN", "synthetic.key")
	t.Setenv("INVALID_EPP_TOKEN", "secret\r\nInjected: value")
	missing := strconv.Quote(filepath.Join(t.TempDir(), "missing"))
	for name, fields := range map[string]string{
		"unbracketed IPv6":            `"type":"bearer","endpoints":{"::1:443":{"tokenEnv":"TEST_EPP_TOKEN"}}`,
		"userinfo":                    `"type":"bearer","endpoints":{"name@pod:443":{"tokenEnv":"TEST_EPP_TOKEN"}}`,
		"missing source":              `"type":"bearer"`,
		"unsupported scheme":          `"type":"basic","tokenEnv":"TEST_EPP_TOKEN"`,
		"inline":                      `"type":"bearer","token":"secret"`,
		"invalid header":              `"type":"bearer","tokenEnv":"INVALID_EPP_TOKEN"`,
		"relative path":               `"type":"bearer","tokenFile":"relative"`,
		"missing file":                `"type":"bearer","tokenFile":` + missing,
		"ambiguous":                   `"type":"bearer","tokenEnv":"TEST_EPP_TOKEN","tokenFile":` + missing,
		"fallback":                    `"type":"bearer","tokenEnv":"TEST_EPP_TOKEN","endpoints":{"pod:443":{"tokenEnv":"TEST_EPP_TOKEN"}}`,
		"empty mapping":               `"type":"bearer","endpoints":{}`,
		"no port":                     `"type":"bearer","endpoints":{"pod":{"tokenEnv":"TEST_EPP_TOKEN"}}`,
		"invalid port":                `"type":"bearer","endpoints":{"pod:65536":{"tokenEnv":"TEST_EPP_TOKEN"}}`,
		"invalid endpoint credential": `"type":"bearer","endpoints":{"[::1]:443":{"tokenFile":` + missing + `}}`,
	} {
		t.Run(name, func(t *testing.T) {
			params := json.RawMessage(`{"scheme":"https","insecureSkipVerify":false,"auth":{` + fields + `}}`)
			_, err := models.ModelDataSourceFactory("test", fwkplugin.StrictDecoder(params), nil)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret")
		})
	}
}
