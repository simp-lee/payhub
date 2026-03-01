package payhub

import (
	"context"
	"net/http"
)

// Logger defines a minimal structured logging interface used by payhub.
// Implementations must be safe for concurrent use.
type Logger interface {
	// Info logs an informational message with optional key-value pairs.
	Info(ctx context.Context, msg string, keysAndValues ...interface{})
	// Error logs an error message with optional key-value pairs.
	Error(ctx context.Context, msg string, keysAndValues ...interface{})
}

// noopLogger is a Logger that silently discards all log output.
type noopLogger struct{}

func (noopLogger) Info(context.Context, string, ...interface{})  {}
func (noopLogger) Error(context.Context, string, ...interface{}) {}

// options holds internal configuration applied via Option functions.
type options struct {
	logger     Logger
	httpClient *http.Client
}

// Option configures optional settings for payhub clients.
type Option func(*options)

// WithLogger returns an Option that sets the Logger used by a payhub client.
// If l is nil, the default no-op logger is used.
func WithLogger(l Logger) Option {
	return func(o *options) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithHTTPClient returns an Option that sets the *http.Client used by a payhub client.
// If c is nil, the option is ignored and the default behaviour is preserved.
func WithHTTPClient(c *http.Client) Option {
	return func(o *options) {
		if c != nil {
			o.httpClient = c
		}
	}
}

// applyOptions creates a default options (noopLogger, nil httpClient) and
// applies all provided Option functions to it.
func applyOptions(opts []Option) *options {
	o := &options{
		logger: noopLogger{},
	}
	for _, fn := range opts {
		if fn == nil {
			continue
		}
		fn(o)
	}
	return o
}
