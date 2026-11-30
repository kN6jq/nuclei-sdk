package template

import (
	"errors"
	"fmt"
)

const (
	defaultMaxResponseBytes int64 = 2 * 1024 * 1024
	defaultMaxEvidenceBytes int64 = 2 * 1024 * 1024
)

var (
	// ErrRequestLimitExceeded 表示单次模板执行已达到最大请求数。
	ErrRequestLimitExceeded = errors.New("nuclei-sdk: request limit exceeded")
)

// ExecutionLimits 限制单次模板执行消耗的资源；小于等于 0 的字段使用默认值或不限。
// MaxRequests 与 MaxRedirects 为 0 时不额外限制，MaxRedirects 仍受模板策略约束。
// MaxEvidenceBytes 仅截断 Result.Response，不改变匹配与提取使用的响应内容。
type ExecutionLimits struct {
	MaxResponseBytes int64
	MaxRequests      int
	MaxRedirects     int
	MaxEvidenceBytes int64
}

// DefaultExecutionLimits 返回与旧版默认响应体上限一致的执行限制。
func DefaultExecutionLimits() ExecutionLimits {
	return ExecutionLimits{
		MaxResponseBytes: defaultMaxResponseBytes,
		MaxEvidenceBytes: defaultMaxEvidenceBytes,
	}
}

func (l ExecutionLimits) normalized() ExecutionLimits {
	defaults := DefaultExecutionLimits()
	if l.MaxResponseBytes <= 0 {
		l.MaxResponseBytes = defaults.MaxResponseBytes
	}
	if l.MaxEvidenceBytes <= 0 {
		l.MaxEvidenceBytes = defaults.MaxEvidenceBytes
	}
	if l.MaxRequests < 0 {
		l.MaxRequests = 0
	}
	if l.MaxRedirects < 0 {
		l.MaxRedirects = 0
	}
	return l
}

func (l ExecutionLimits) validate() error {
	if l.MaxRequests < 0 || l.MaxRedirects < 0 {
		return fmt.Errorf("nuclei-sdk: execution limits must not be negative")
	}
	return nil
}
