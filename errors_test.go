package payhub

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrorKindString(t *testing.T) {
	tests := []struct {
		kind ErrorKind
		want string
	}{
		{ErrKindNetwork, "Network"},
		{ErrKindSignature, "Signature"},
		{ErrKindInvalidParam, "InvalidParam"},
		{ErrKindOrderNotFound, "OrderNotFound"},
		{ErrKindOrderPaid, "OrderPaid"},
		{ErrKindOrderClosed, "OrderClosed"},
		{ErrKindRefundFailed, "RefundFailed"},
		{ErrKindInsufficientBalance, "InsufficientBalance"},
		{ErrKindPlatform, "Platform"},
		{ErrorKind(999), "ErrorKind(999)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.kind.String(); got != tt.want {
				t.Errorf("ErrorKind(%d).String() = %q; want %q", int(tt.kind), got, tt.want)
			}
		})
	}
}

func TestPayErrorError(t *testing.T) {
	tests := []struct {
		name string
		err  *PayError
		want string
	}{
		{
			name: "with code and message",
			err:  &PayError{Kind: ErrKindPlatform, Code: "SYSTEM_ERROR", Message: "system busy"},
			want: "payhub: Platform (SYSTEM_ERROR): system busy",
		},
		{
			name: "with message only",
			err:  &PayError{Kind: ErrKindNetwork, Message: "connection refused"},
			want: "payhub: Network: connection refused",
		},
		{
			name: "with code only",
			err:  &PayError{Kind: ErrKindSignature, Code: "SIGN_ERR"},
			want: "payhub: Signature (SIGN_ERR)",
		},
		{
			name: "kind only",
			err:  &PayError{Kind: ErrKindOrderPaid},
			want: "payhub: OrderPaid",
		},
		{
			name: "with wrapped error",
			err:  &PayError{Kind: ErrKindNetwork, Message: "timeout", Err: fmt.Errorf("dial tcp: i/o timeout")},
			want: "payhub: Network: timeout: dial tcp: i/o timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q; want %q", got, tt.want)
			}
		})
	}
}

func TestPayErrorUnwrap(t *testing.T) {
	inner := fmt.Errorf("inner error")
	pe := &PayError{Kind: ErrKindNetwork, Err: inner}
	if got := pe.Unwrap(); got != inner {
		t.Errorf("Unwrap() = %v; want %v", got, inner)
	}

	pe2 := &PayError{Kind: ErrKindNetwork}
	if got := pe2.Unwrap(); got != nil {
		t.Errorf("Unwrap() = %v; want nil", got)
	}
}

func TestPayErrorIs_SentinelByKind(t *testing.T) {
	// A PayError with Kind ErrKindOrderPaid should match ErrOrderPaid sentinel.
	err := &PayError{Kind: ErrKindOrderPaid, Code: "ORDER_PAID", Message: "already paid"}
	if !errors.Is(err, ErrOrderPaid) {
		t.Error("errors.Is(err, ErrOrderPaid) = false; want true")
	}
	if errors.Is(err, ErrOrderClosed) {
		t.Error("errors.Is(err, ErrOrderClosed) = true; want false")
	}
}

func TestPayErrorIs_AllSentinels(t *testing.T) {
	tests := []struct {
		name     string
		kind     ErrorKind
		sentinel error
		want     bool
	}{
		{"OrderPaid match", ErrKindOrderPaid, ErrOrderPaid, true},
		{"OrderClosed match", ErrKindOrderClosed, ErrOrderClosed, true},
		{"RefundFailed match", ErrKindRefundFailed, ErrRefundFailed, true},
		{"InsufficientBalance match", ErrKindInsufficientBalance, ErrInsufficientBalance, true},
		{"OrderPaid vs OrderClosed", ErrKindOrderPaid, ErrOrderClosed, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := &PayError{Kind: tt.kind, Message: "test"}
			if got := errors.Is(err, tt.sentinel); got != tt.want {
				t.Errorf("errors.Is(err, sentinel) = %v; want %v", got, tt.want)
			}
		})
	}
}

func TestPayErrorAs(t *testing.T) {
	original := &PayError{Kind: ErrKindPlatform, Code: "FAIL", Message: "platform error"}
	wrapped := fmt.Errorf("wrap: %w", original)

	var pe *PayError
	if !errors.As(wrapped, &pe) {
		t.Fatal("errors.As(wrapped, &pe) = false; want true")
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("pe.Kind = %v; want %v", pe.Kind, ErrKindPlatform)
	}
	if pe.Code != "FAIL" {
		t.Errorf("pe.Code = %q; want %q", pe.Code, "FAIL")
	}
	if pe.Message != "platform error" {
		t.Errorf("pe.Message = %q; want %q", pe.Message, "platform error")
	}
}

func TestPayErrorIs_WrappedWithFmtErrorf(t *testing.T) {
	original := &PayError{Kind: ErrKindOrderPaid, Code: "PAID", Message: "order already paid"}
	wrapped := fmt.Errorf("handler: %w", original)

	if !errors.Is(wrapped, ErrOrderPaid) {
		t.Error("errors.Is(wrapped, ErrOrderPaid) = false; want true")
	}
}

func TestPayErrorIs_NonPayError(t *testing.T) {
	pe := &PayError{Kind: ErrKindNetwork, Message: "timeout"}
	plainErr := fmt.Errorf("some other error")
	if errors.Is(pe, plainErr) {
		t.Error("errors.Is(pe, plainErr) = true; want false")
	}
}

func TestPayErrorWrapChain(t *testing.T) {
	inner := fmt.Errorf("connection reset")
	payErr := &PayError{Kind: ErrKindOrderPaid, Code: "ORDER_PAID", Message: "already paid", Err: inner}
	wrap1 := fmt.Errorf("service: %w", payErr)
	wrap2 := fmt.Errorf("handler: %w", wrap1)

	// errors.Is traverses multi-level wrap chain to match sentinel
	if !errors.Is(wrap2, ErrOrderPaid) {
		t.Error("errors.Is(wrap2, ErrOrderPaid) = false; want true")
	}

	// errors.As extracts PayError from multi-level wrap chain
	var pe *PayError
	if !errors.As(wrap2, &pe) {
		t.Fatal("errors.As(wrap2, &pe) = false; want true")
	}
	if pe.Kind != ErrKindOrderPaid {
		t.Errorf("pe.Kind = %v; want %v", pe.Kind, ErrKindOrderPaid)
	}
	if pe.Code != "ORDER_PAID" {
		t.Errorf("pe.Code = %q; want %q", pe.Code, "ORDER_PAID")
	}
	if pe.Message != "already paid" {
		t.Errorf("pe.Message = %q; want %q", pe.Message, "already paid")
	}

	// errors.Unwrap on the extracted PayError returns the original inner error
	if unwrapped := errors.Unwrap(pe); unwrapped != inner {
		t.Errorf("errors.Unwrap(pe) = %v; want %v", unwrapped, inner)
	}
}

func TestPayErrorNilReceiverSafety(t *testing.T) {
	var pe *PayError

	if got := pe.Error(); got != "payhub: <nil>" {
		t.Errorf("(*PayError)(nil).Error() = %q; want %q", got, "payhub: <nil>")
	}

	if got := pe.Unwrap(); got != nil {
		t.Errorf("(*PayError)(nil).Unwrap() = %v; want nil", got)
	}

	if got := pe.Is(ErrOrderPaid); got {
		t.Error("(*PayError)(nil).Is(ErrOrderPaid) = true; want false")
	}

	var err error = pe
	if got := errors.Is(err, ErrOrderPaid); got {
		t.Error("errors.Is((*PayError)(nil), ErrOrderPaid) = true; want false")
	}
}

func TestPayErrorIs_ZeroKindGuard(t *testing.T) {
	zero := &PayError{}
	if errors.Is(zero, &PayError{}) {
		t.Error("errors.Is(zero, &PayError{}) = true; want false")
	}

	nonZero := &PayError{Kind: ErrKindOrderPaid}
	if errors.Is(nonZero, &PayError{}) {
		t.Error("errors.Is(nonZero, &PayError{}) = true; want false")
	}

	if errors.Is(zero, ErrOrderPaid) {
		t.Error("errors.Is(zero, ErrOrderPaid) = true; want false")
	}
}

func TestSentinelErrorsAreNotPayErrorPointers(t *testing.T) {
	err := &PayError{Kind: ErrKindOrderPaid}
	if !errors.Is(err, ErrOrderPaid) {
		t.Fatal("errors.Is(err, ErrOrderPaid) = false; want true")
	}

	var pe *PayError
	if errors.As(ErrOrderPaid, &pe) {
		t.Fatal("errors.As(ErrOrderPaid, &pe) = true; want false")
	}
}
