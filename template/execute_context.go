package template

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

// ExecutionContext 保存单次模板执行的可取消上下文、HTTP 客户端与资源限制。
type ExecutionContext struct {
	Context context.Context
	Client  *http.Client
	Limits  ExecutionLimits

	// InteractshURLs tracks all interactsh URLs generated during this execution.
	InteractshURLs []string

	requests atomic.Int64
}

func newExecutionContext(ctx context.Context, client *http.Client, limits ExecutionLimits) *ExecutionContext {
	return &ExecutionContext{Context: ctx, Client: client, Limits: limits.normalized()}
}

func (ec *ExecutionContext) checkContext() error {
	if ec == nil || ec.Context == nil {
		return nil
	}
	return ec.Context.Err()
}

func (ec *ExecutionContext) requestContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ec.Context, timeout)
}

func (ec *ExecutionContext) buildClient(req *Request) (*http.Client, error) {
	if err := ec.checkContext(); err != nil {
		return nil, err
	}
	if ec.Client != nil {
		return ec.Client, nil
	}
	return clientForExecution(nil, req, ec.Limits.normalized(), &ec.requests)
}
