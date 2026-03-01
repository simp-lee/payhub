package payhub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// ErrorKind categorizes the type of payment error.
type ErrorKind int

const (
	// ErrKindNetwork indicates a network-level error (timeout, connection refused, etc.).
	ErrKindNetwork ErrorKind = iota + 1
	// ErrKindSignature indicates a signature verification failure.
	ErrKindSignature
	// ErrKindInvalidParam indicates that one or more request parameters are invalid.
	ErrKindInvalidParam
	// ErrKindOrderNotFound indicates that the specified order was not found.
	ErrKindOrderNotFound
	// ErrKindOrderPaid indicates that the order has already been paid.
	ErrKindOrderPaid
	// ErrKindOrderClosed indicates that the order has been closed.
	ErrKindOrderClosed
	// ErrKindRefundFailed indicates that the refund operation failed.
	ErrKindRefundFailed
	// ErrKindInsufficientBalance indicates insufficient account balance.
	ErrKindInsufficientBalance
	// ErrKindPlatform indicates a platform-specific error returned by the payment provider.
	ErrKindPlatform
)

// String returns the string representation of the ErrorKind.
func (k ErrorKind) String() string {
	switch k {
	case ErrKindNetwork:
		return "Network"
	case ErrKindSignature:
		return "Signature"
	case ErrKindInvalidParam:
		return "InvalidParam"
	case ErrKindOrderNotFound:
		return "OrderNotFound"
	case ErrKindOrderPaid:
		return "OrderPaid"
	case ErrKindOrderClosed:
		return "OrderClosed"
	case ErrKindRefundFailed:
		return "RefundFailed"
	case ErrKindInsufficientBalance:
		return "InsufficientBalance"
	case ErrKindPlatform:
		return "Platform"
	default:
		return fmt.Sprintf("ErrorKind(%d)", int(k))
	}
}

// Sentinel errors for common payment error conditions.
// Use errors.Is to check whether an error matches one of these sentinels.
type kindSentinel struct {
	kind ErrorKind
	name string
}

func (s kindSentinel) Error() string {
	return "payhub: " + s.name
}

var (
	// ErrOrderPaid is a sentinel error indicating the order has already been paid.
	ErrOrderPaid error = kindSentinel{kind: ErrKindOrderPaid, name: "OrderPaid"}
	// ErrOrderClosed is a sentinel error indicating the order has been closed.
	ErrOrderClosed error = kindSentinel{kind: ErrKindOrderClosed, name: "OrderClosed"}
	// ErrRefundFailed is a sentinel error indicating the refund operation failed.
	ErrRefundFailed error = kindSentinel{kind: ErrKindRefundFailed, name: "RefundFailed"}
	// ErrInsufficientBalance is a sentinel error indicating insufficient account balance.
	ErrInsufficientBalance error = kindSentinel{kind: ErrKindInsufficientBalance, name: "InsufficientBalance"}
)

// PayError represents a structured payment error with category, platform error code,
// human-readable message, and an optional wrapped underlying error.
//
// PayError implements the error interface and supports errors.Is and errors.As.
// When compared via errors.Is against a sentinel PayError (e.g., ErrOrderPaid),
// it matches if both errors share the same Kind.
type PayError struct {
	// Kind categorizes the error.
	Kind ErrorKind
	// Code is the platform-specific error code (e.g., "ORDER_PAID", "SYSTEM_ERROR").
	Code string
	// Message is a human-readable description of the error.
	Message string
	// Err is the wrapped underlying error, if any.
	Err error
}

// Error returns a formatted string representation of the PayError.
func (e *PayError) Error() string {
	if e == nil {
		return "payhub: <nil>"
	}

	s := "payhub: " + e.Kind.String()
	if e.Code != "" {
		s += " (" + e.Code + ")"
	}
	if e.Message != "" {
		s += ": " + e.Message
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the underlying wrapped error, enabling errors.Unwrap and errors.As
// to traverse the error chain.
func (e *PayError) Unwrap() error {
	if e == nil {
		return nil
	}

	return e.Err
}

// Is reports whether target matches this PayError. If target is also a *PayError,
// it matches when both share the same Kind. This allows sentinel comparisons like
// errors.Is(err, ErrOrderPaid) to work when Kind values match.
func (e *PayError) Is(target error) bool {
	if e == nil {
		return false
	}
	if e.Kind == 0 {
		return false
	}

	switch t := target.(type) {
	case *PayError:
		if t == nil || t.Kind == 0 {
			return false
		}
		return e.Kind == t.Kind
	case kindSentinel:
		return e.Kind == t.kind
	case *kindSentinel:
		if t == nil {
			return false
		}
		return e.Kind == t.kind
	default:
		return false
	}
}

func isNetworkError(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}

	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH:
			return true
		}
	}

	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "no such host") ||
		strings.Contains(msg, "context deadline exceeded") ||
		strings.Contains(msg, "context canceled")
}
