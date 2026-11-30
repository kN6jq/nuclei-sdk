# nuclei-sdk

A lightweight, standalone Go SDK for executing nuclei-compatible HTTP vulnerability templates.

## Features

- Parse and execute nuclei YAML templates
- HTTP-based vulnerability scanning
- DSL expressions for complex matching and extraction
- Flow-based request orchestration
- Variable substitution with built-in functions
- Only HTTP templates supported (trimmed from full nuclei)

## Installation

```bash
go get github.com/kN6jq/nuclei-sdk
```

## Quick Start

```go
package main

import (
    "fmt"
    "os"
    nuclei "github.com/kN6jq/nuclei-sdk/nuclei"
)

func main() {
    data, _ := os.ReadFile("template.yaml")
    tmpl, _ := nuclei.Parse(data)
    tmpl.Compile()

    result, _ := tmpl.Execute("http://example.com")
    if result.Matched {
        fmt.Printf("Vulnerability detected: %s\n", result.TemplateName)
    }
}
```

## Loading Multiple Templates

```go
package main

import (
    "fmt"
    nuclei "github.com/kN6jq/nuclei-sdk/nuclei"
)

func main() {
    templates, _ := nuclei.LoadFromDir("./nuclei-templates")
    for _, tmpl := range templates {
        result, _ := tmpl.Execute("http://example.com")
        if result.Matched {
            fmt.Printf("Matched: %s\n", result.TemplateName)
        }
    }
}
```

## Template Format

nuclei-sdk supports a subset of nuclei YAML template format:

```yaml
id: example-vulnerability
info:
  name: Example Vulnerability
  author: yourname
  severity: high

http:
  - raw:
      - |
        GET /admin HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: word
        words:
          - "Welcome Admin"
        part: body
```

## API Reference

### nuclei package

Main entry point for parsing and executing templates.

```go
tmpl, err := nuclei.Parse(data)                              // Parse YAML into Template
err = tmpl.Compile()                                        // Prepare template (compile regex, etc)
result, err := tmpl.Execute(url)                            // Execute against target
result, err := tmpl.ExecuteContext(ctx, url)                // Execute with cancellation/deadline
result, err := tmpl.ExecuteWithClient(url, client)          // Execute with *http.Client
result, err := tmpl.ExecuteWithClientContext(ctx, url, client)
result, err := tmpl.ExecuteWithOptions(url, options)        // Client, limits, and optional OOB client
result, err := tmpl.ExecuteWithOptionsContext(ctx, url, options)
templates, err := nuclei.LoadFromDir(dir)                   // Load templates from directory
templates, err := nuclei.LoadFromFS(fsys, root)             // Load templates from fs.FS
```

`Execute`, `ExecuteWithClient`, and `ExecuteWithOptions` remain available and use a background context. New code should use the context variants. Cancellation and deadline errors are returned to the caller; a nil context or a non-`*http.Client` value passed to `ExecuteWithClient` returns an error. A nil client uses the default template client.

### Execution limits

`ExecuteOptions.Limits` accepts an `ExecutionLimits` value. Nil limits use `DefaultExecutionLimits()`.

```go
limits := nuclei.DefaultExecutionLimits()
limits.MaxResponseBytes = 1 << 20
limits.MaxRequests = 8
limits.MaxRedirects = 2
limits.MaxEvidenceBytes = 64 << 10

result, err := tmpl.ExecuteWithOptionsContext(ctx, targetURL, &nuclei.ExecuteOptions{
    Client: sharedClient,
    Limits: &limits,
})
```

- `MaxResponseBytes` caps each response body before matching and extraction. The default is 2 MiB; excess bytes are discarded, not returned as an execution error.
- `MaxRequests` caps transport-level requests across all request blocks and flow branches. Redirect requests count toward this limit. Exceeding it returns `nuclei.ErrRequestLimitExceeded`. Zero means no additional limit.
- `MaxRedirects` caps redirects followed by the client. The template's `host-redirects` and `max-redirects` policy still applies to the default client. Zero means no SDK-added redirect limit.
- `MaxEvidenceBytes` truncates `Result.Response` after matching and extraction. The default is 2 MiB. Matching and extraction continue to use the complete response allowed by `MaxResponseBytes`.

The custom client is copied for each execution, so its transport, cookie jar, timeout, and redirect policy are retained without mutating the caller's client. The SDK adds request counting and redirect limits to that copy.

### Out-of-band detection

OOB support remains opt-in:

```go
oobClient, err := nuclei.NewInteractshClient(&nuclei.InteractshOptions{
    ServerURL: "oast.example.com",
})
if err != nil {
    return err
}
defer oobClient.Close()

result, err := tmpl.ExecuteWithOptionsContext(ctx, targetURL, &nuclei.ExecuteOptions{
    InteractshClient: oobClient,
})
```

When `InteractshClient` is nil or uninitialized, the SDK does not initialize an OOB connection. Templates containing `{{interactsh-url}}` use the local `interactsh.placeholder` value.

### Types

- `Template` - parsed template with context and legacy execution methods
- `ExecuteOptions` - optional custom client, execution limits, and OOB client
- `ExecutionLimits` - response, request, redirect, and evidence caps
- `Result` - execution result with Matched, Extracts, DynamicValues
- `Matcher` - condition checker (word/regex/status/dsl)
- `Extractor` - data extractor (regex/kval/json/dsl)
- `Info` - template metadata (Name, Author, Severity, etc.)
- `ResponseData` - HTTP response data (StatusCode, Body, Headers, etc.)

### DSL Package

Evaluate DSL expressions programmatically:

```go
ctx := map[string]interface{}{
    "status_code": 200,
    "body":        "admin panel",
}
result := dsl.EvaluateDSLBool(`contains(body, "admin") && status_code == 200`, ctx)
```

Available DSL functions:
- `contains(s, substr)`, `contains_all(s, substr...)`, `contains_any(s, substr...)`
- `to_lower(s)`, `to_upper(s)`, `len(s)`
- `md5(s)`, `base64(s)`, `base64_decode(s)`
- `url_encode(s)`, `url_decode(s)`, `hex_encode(s)`
- `rand_text_alpha(n)`, `rand_text_alphanumeric(n)`, `rand_base(n)`
- `regex(pattern, text)`

### Variables Package

Build variable context and substitute template variables:

```go
vars := variables.BuildVariableContext(targetURL, templateVars, randStr)
substituted := variables.Substitute(requestRaw, vars)
```

## Examples

- `examples/basic/main.go` - Single template execution
- `examples/batch/main.go` - Execute multiple templates
- `examples/custom-client/main.go` - Custom HTTP client

Run an example:

```bash
cd examples/basic
go run main.go <template.yaml> <target-url>
```

## Package Structure

```
nuclei-sdk/
├── nuclei/      # Main package with Parse, LoadFromDir, type exports
├── http/        # HTTP client and response handling
├── template/    # Template model, compile, execute logic
├── matcher/     # Response matching (word, regex, status, dsl)
├── extractor/    # Data extraction (regex, kval, json, dsl)
├── dsl/          # DSL expression parser and evaluator
├── variables/    # Variable substitution and context building
└── examples/     # Usage examples
```

## Limitations

- Only HTTP protocol templates supported (no TCP, DNS, SSL, etc.)
- No workflows or multi-protocol orchestration
- No nuclei-cloud integration
- No output formatters (JSON, HTML, etc.)

## License

MIT