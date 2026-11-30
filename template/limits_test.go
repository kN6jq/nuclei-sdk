package template

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExecutionLimitsResponseBytesAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
	}{
		{name: "structured", source: structuredTemplate},
		{name: "raw", source: rawTemplate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat("a", 64) + "secret"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			limits := ExecutionLimits{MaxResponseBytes: 64, MaxEvidenceBytes: 48}
			source := strings.Replace(tc.source, "    matchers:", "    matchers-condition: and\n    matchers:", 1)
			source = strings.Replace(source, "        status: [200]", "        status: [200]\n      - type: word\n        part: body\n        words: [\"secret\"]", 1)
			tmpl := mustTemplate(t, source)
			result, err := tmpl.ExecuteWithOptions(srv.URL, &ExecuteOptions{Limits: &limits})
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if result.Matched {
				t.Fatal("truncated body must not expose a matcher beyond the response limit")
			}
			if int64(len(result.Response)) != limits.MaxEvidenceBytes {
				t.Fatalf("evidence bytes=%d, want %d", len(result.Response), limits.MaxEvidenceBytes)
			}
			if strings.Contains(result.Response, "secret") {
				t.Fatal("evidence contains data beyond the response limit")
			}
		})
	}
}

func TestExecutionLimitsMatchUsesFullAllowedBody(t *testing.T) {
	body := strings.Repeat("a", 63) + "secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	source := `id: body-limit
info:
  name: Body Limit
http:
  - path: ["{{BaseURL}}/"]
    matchers:
      - type: word
        part: body
        words: ["secret"]
`
	limits := ExecutionLimits{MaxResponseBytes: int64(len(body)), MaxEvidenceBytes: 24}
	result, err := mustTemplate(t, source).ExecuteWithOptions(srv.URL, &ExecuteOptions{Limits: &limits})
	if err != nil || result == nil || !result.Matched {
		t.Fatalf("result=%v err=%v, want match", result, err)
	}
	if len(result.Response) != 24 {
		t.Fatalf("evidence bytes=%d, want 24", len(result.Response))
	}
}

func TestExecutionLimitsMaxRequestsAcrossRequestBlocks(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	source := `id: request-limit
info:
  name: Request Limit
http:
  - path: ["{{BaseURL}}/first"]
    matchers:
      - type: status
        status: [200]
  - path: ["{{BaseURL}}/second"]
    matchers:
      - type: status
        status: [200]
`
	limits := ExecutionLimits{MaxRequests: 1}
	_, err := mustTemplate(t, source).ExecuteWithOptions(srv.URL, &ExecuteOptions{Limits: &limits})
	if !errors.Is(err, ErrRequestLimitExceeded) {
		t.Fatalf("err=%v, want ErrRequestLimitExceeded", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests=%d, want 1", requests.Load())
	}
}

func TestExecutionLimitsMaxRequestsIncludesRedirects(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/one", http.StatusFound)
		case "/one":
			http.Redirect(w, r, "/two", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	limits := ExecutionLimits{MaxRequests: 2}
	_, err := mustTemplate(t, structuredTemplate).ExecuteWithClientContext(context.Background(), srv.URL+"/start", srv.Client())
	if err != nil {
		t.Fatalf("execute without limits: %v", err)
	}
	requests.Store(0)
	source := strings.Replace(structuredTemplate, "/test", "/start", 1)
	_, err = mustTemplate(t, source).ExecuteWithOptions(srv.URL, &ExecuteOptions{Client: srv.Client(), Limits: &limits})
	if !errors.Is(err, ErrRequestLimitExceeded) {
		t.Fatalf("err=%v, want ErrRequestLimitExceeded", err)
	}
	if requests.Load() != 2 {
		t.Fatalf("requests=%d, want 2", requests.Load())
	}
}

func TestExecutionLimitsMaxRedirects(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/one", http.StatusFound)
		case "/one":
			http.Redirect(w, r, "/two", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()
	source := strings.Replace(structuredTemplate, "/test", "/start", 1)
	limits := ExecutionLimits{MaxRedirects: 1}
	result, err := mustTemplate(t, source).ExecuteWithOptions(srv.URL, &ExecuteOptions{Client: srv.Client(), Limits: &limits})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result == nil || !strings.Contains(result.Response, "Location: /two") {
		t.Fatalf("result=%v, want redirect response from /one", result)
	}
	if got := strings.Join(paths, ","); got != "/start,/one" {
		t.Fatalf("paths=%q, want /start,/one", got)
	}
}

func TestExecutionLimitsMaxRequestsInFlow(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	source := `id: flow-limit
info:
  name: Flow Limit
flow: http(1) && http(2)
http:
  - path: ["{{BaseURL}}/first"]
  - path: ["{{BaseURL}}/second"]
`
	limits := ExecutionLimits{MaxRequests: 1}
	_, err := mustTemplate(t, source).ExecuteWithOptions(srv.URL, &ExecuteOptions{Limits: &limits})
	if !errors.Is(err, ErrRequestLimitExceeded) {
		t.Fatalf("err=%v, want ErrRequestLimitExceeded", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests=%d, want 1", requests.Load())
	}
}

func TestExecutionLimitsRejectNegativeValues(t *testing.T) {
	for _, limits := range []ExecutionLimits{{MaxRequests: -1}, {MaxRedirects: -1}} {
		_, err := mustTemplate(t, structuredTemplate).ExecuteWithOptions("http://example.test", &ExecuteOptions{Limits: &limits})
		if err == nil {
			t.Fatalf("limits %+v should return an error", limits)
		}
	}
}

func TestDefaultExecutionLimits(t *testing.T) {
	limits := DefaultExecutionLimits()
	if limits.MaxResponseBytes != 2*1024*1024 || limits.MaxEvidenceBytes != 2*1024*1024 {
		t.Fatalf("unexpected defaults: %+v", limits)
	}
	if limits.MaxRequests != 0 || limits.MaxRedirects != 0 {
		t.Fatalf("default counts must remain unlimited: %+v", limits)
	}
}
