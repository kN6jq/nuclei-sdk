package template

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const structuredTemplate = `id: structured-test
info:
  name: Structured Test
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/test"
    matchers:
      - type: status
        status: [200]
`

const rawTemplate = `id: raw-test
info:
  name: Raw Test
  severity: info
http:
  - raw:
      - |
        GET /test HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status: [200]
`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mustTemplate(t *testing.T, source string) *Template {
	t.Helper()
	tmpl, err := Parse([]byte(source))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := tmpl.Compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	return tmpl
}

func TestExecuteContextAlreadyCanceled(t *testing.T) {
	var requests atomic.Int64
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, errors.New("unexpected request")
	})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result, err := mustTemplate(t, structuredTemplate).ExecuteWithClientContext(ctx, "http://example.test", client)
	if !errors.Is(err, context.Canceled) || result != nil {
		t.Fatalf("result=%v err=%v, want nil context.Canceled", result, err)
	}
	if requests.Load() != 0 {
		t.Fatal("canceled execution sent a request")
	}
}

func TestExecuteContextCancelsInFlightRequest(t *testing.T) {
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-started
		cancel()
	}()

	_, err := mustTemplate(t, rawTemplate).ExecuteContext(ctx, srv.URL)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
}

func TestExecuteContextDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := mustTemplate(t, structuredTemplate).ExecuteContext(ctx, srv.URL)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want context.DeadlineExceeded", err)
	}
}

func TestExecuteWithClientUsesClientForRawAndStructured(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
	}{
		{name: "structured", source: structuredTemplate},
		{name: "raw", source: rawTemplate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				if req.URL.Path != "/test" {
					t.Fatalf("custom transport did not receive request: path=%s headers=%v", req.URL.Path, req.Header)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("ok")),
					Request:    req,
				}, nil
			})}
			tmpl := mustTemplate(t, tc.source)
			result, err := tmpl.ExecuteWithClient("http://example.test", client)
			if err != nil || result == nil || !result.Matched {
				t.Fatalf("result=%v err=%v, want match", result, err)
			}
			if calls.Load() != 1 {
				t.Fatalf("requests=%d, want 1", calls.Load())
			}
			if client.CheckRedirect != nil || client.Transport == nil {
				t.Fatal("execution mutated the caller's client")
			}
			result, err = tmpl.ExecuteWithClientContext(context.Background(), "http://example.test", client)
			if err != nil || result == nil || !result.Matched || calls.Load() != 2 {
				t.Fatalf("context result=%v err=%v requests=%d, want match with 2 requests", result, err, calls.Load())
			}
		})
	}
}

func TestExecuteWithClientRejectsInvalidClient(t *testing.T) {
	tmpl := mustTemplate(t, structuredTemplate)
	for _, client := range []interface{}{"not a client", (*http.Client)(nil)} {
		if _, err := tmpl.ExecuteWithClient("http://example.test", client); err == nil {
			t.Fatalf("client %T should return an error", client)
		}
	}
}

func TestExecuteWithNilClientUsesDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	result, err := mustTemplate(t, structuredTemplate).ExecuteWithClient(srv.URL, nil)
	if err != nil || result == nil || !result.Matched {
		t.Fatalf("result=%v err=%v, want match", result, err)
	}
}

func TestExecuteWithoutOOBClient(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	source := `id: no-oob
info:
  name: No OOB
http:
  - path: ["{{BaseURL}}/{{interactsh-url}}"]
`
	result, err := mustTemplate(t, source).Execute(srv.URL)
	if err != nil || result == nil || !result.Matched {
		t.Fatalf("result=%v err=%v, want match", result, err)
	}
	if !strings.Contains(path, "interactsh.placeholder") {
		t.Fatalf("path=%q, want local placeholder", path)
	}
}
