# HTTP Data Source

The HTTP Data Source is a base implementation for data layer sources that retrieve data via HTTP/HTTPS. It is designed to be embedded or used by specific data source plugins to handle the mechanics of HTTP polling and parsing. 

## Features

-   Supports both `http` and `https` schemes.
-   Configurable TLS certificate verification (skip verification).
-   Pluggable response parsers.
-   Directly polls endpoints based on their addressable metadata.
-   Does not follow HTTP redirects. A redirect response fails the poll, so a polled endpoint cannot point the request at another address.

## Usage in Other Plugins

The `metrics-data-source` uses `HTTPDataSource` as its underlying implementation, providing it with a Prometheus-specific parser.

## Bearer authentication

The models, metrics, multicluster metrics and DCGM data sources accept `parameters.auth`.
Omit it for anonymous polling. Bearer authentication applies to outbound GETs only.
Use HTTPS with server verification. Set `insecureSkipVerify: false` for system roots
or supply `caCertPath` on sources that support a private CA.

### Shared credential

Use one key only when every endpoint discovered by this source can receive it.
For [models-responder](../../../requesthandling/responder/models/README.md), enable
`--allow-experimental-plugins=true` and declare the models source explicitly.

```yaml
apiVersion: llm-d.ai/v1
kind: EndpointPickerConfig
plugins:
- type: models-responder
- type: models-data-source
  parameters:
    scheme: https
    insecureSkipVerify: false
    interval: 5s
    auth:
      type: bearer
      tokenEnv: MODEL_API_KEY
- type: max-score-picker
- type: single-profile-handler
schedulingProfiles:
- name: default
  plugins:
  - pluginRef: max-score-picker
```

Set exactly one of `tokenEnv` or `tokenFile`. Supply the raw token (up to 16 KiB,
without the `Bearer ` prefix). The source validates each reference at startup,
including during `--validate-config`. Environment variables are read once.

### Per-endpoint credentials

Replace the shared `auth` block with a mapping to restrict which key reaches each
target. Keys match the exact request `host:port` after address and port overrides.
An unmapped target fails the poll before any network request. A shared fallback
is invalid.

```yaml
auth:
  type: bearer
  endpoints:
    "10.0.0.11:8443":
      tokenEnv: MODEL_A_API_KEY
    "[2001:db8::2]:8443":
      tokenFile: /var/run/secrets/model-b/token
```

Use an absolute path for `tokenFile`. Mount a Kubernetes Secret as a directory
so updates reach the file. A `subPath` mount does not receive updates. Each
credential reopens its file on the first poll at least one second after its last
read, including after a failed read. An unreadable or invalid file clears the
cached header and fails the poll. A valid replacement resumes polling without
a restart.

A 401 or 403 fails the poll before parsing. The source never follows redirects.
Track [authentication failures](../../../../../../../docs/metrics.md#data-layer)
by source type and reason.
