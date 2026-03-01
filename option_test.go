package payhub

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// spyLogger records calls for test assertions.
type spyLogger struct {
	infoCalls  int
	errorCalls int
}

func (l *spyLogger) Info(_ context.Context, _ string, _ ...interface{})  { l.infoCalls++ }
func (l *spyLogger) Error(_ context.Context, _ string, _ ...interface{}) { l.errorCalls++ }

func TestNoopLoggerImplementsLogger(t *testing.T) {
	var l Logger = noopLogger{}
	// Must not panic.
	l.Info(context.Background(), "test", "key", "value")
	l.Error(context.Background(), "test", "key", "value")
}

func TestApplyOptionsDefaults(t *testing.T) {
	o := applyOptions(nil)
	if o == nil {
		t.Fatal("applyOptions(nil) returned nil")
	}
	if o.logger == nil {
		t.Error("expected default logger, got nil")
	}
	if _, ok := o.logger.(noopLogger); !ok {
		t.Errorf("expected noopLogger, got %T", o.logger)
	}
	if o.httpClient != nil {
		t.Error("expected nil httpClient by default")
	}
}

func TestWithLogger(t *testing.T) {
	spy := &spyLogger{}
	o := applyOptions([]Option{WithLogger(spy)})
	if o.logger != spy {
		t.Errorf("expected spyLogger, got %T", o.logger)
	}
}

func TestWithLoggerNilKeepsDefault(t *testing.T) {
	o := applyOptions([]Option{WithLogger(nil)})
	if _, ok := o.logger.(noopLogger); !ok {
		t.Errorf("expected noopLogger when nil logger passed, got %T", o.logger)
	}
}

func TestWithHTTPClient(t *testing.T) {
	c := &http.Client{Timeout: 5 * time.Second}
	o := applyOptions([]Option{WithHTTPClient(c)})
	if o.httpClient != c {
		t.Error("expected custom http.Client")
	}
}

func TestWithHTTPClientNilIgnored(t *testing.T) {
	o := applyOptions([]Option{WithHTTPClient(nil)})
	if o.httpClient != nil {
		t.Error("expected nil httpClient when nil passed")
	}
}

func TestMultipleOptions(t *testing.T) {
	spy := &spyLogger{}
	c := &http.Client{Timeout: 10 * time.Second}
	o := applyOptions([]Option{WithLogger(spy), WithHTTPClient(c)})
	if o.logger != spy {
		t.Error("logger not set")
	}
	if o.httpClient != c {
		t.Error("httpClient not set")
	}
}

func TestApplyOptionsNilOptionIgnored(t *testing.T) {
	spy := &spyLogger{}
	o := applyOptions([]Option{nil, WithLogger(spy)})
	if o == nil {
		t.Fatal("applyOptions returned nil")
	}
	if o.logger != spy {
		t.Errorf("expected spyLogger, got %T", o.logger)
	}
}
