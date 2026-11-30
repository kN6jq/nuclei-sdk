package template

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

type countingTransport struct {
	base     http.RoundTripper
	limit    int
	requests *atomic.Int64
}

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Context().Err() != nil {
		return nil, req.Context().Err()
	}
	if t.limit > 0 && t.requests.Add(1) > int64(t.limit) {
		return nil, ErrRequestLimitExceeded
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// clientForExecution 复制客户端配置，避免并发执行或不同模板之间共享可变的 CheckRedirect。
// 自定义客户端的 Transport、Jar、Timeout 与重定向策略保持不变，仅叠加本次执行的限制。
func clientForExecution(client *http.Client, req *Request, limits ExecutionLimits, requests *atomic.Int64) (*http.Client, error) {
	if client == nil {
		client = buildHTTPClient(req)
	} else {
		clone := *client
		client = &clone
	}

	transport := &countingTransport{base: client.Transport, limit: limits.MaxRequests, requests: requests}
	client.Transport = transport
	baseCheckRedirect := client.CheckRedirect
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		if baseCheckRedirect != nil {
			if err := baseCheckRedirect(r, via); err != nil {
				return err
			}
		}
		if limits.MaxRedirects > 0 && len(via) > limits.MaxRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return client, nil
}

func resolveCustomClient(value interface{}) (*http.Client, error) {
	if value == nil {
		return nil, nil
	}
	client, ok := value.(*http.Client)
	if !ok || client == nil {
		return nil, fmt.Errorf("nuclei-sdk: custom client must be a non-nil *http.Client, got %T", value)
	}
	return client, nil
}
