package payhub

import "fmt"

// PayMethod represents the payment method used for an order.
type PayMethod int

const (
	// PayMethodJSAPI is the JSAPI payment method (WeChat Mini Program, Official Account, etc.).
	PayMethodJSAPI PayMethod = iota + 1
	// PayMethodNative is the Native payment method (QR code scan to pay).
	PayMethodNative
	// PayMethodH5 is the H5 payment method (mobile browser).
	PayMethodH5
	// PayMethodApp is the App payment method (in-app payment).
	PayMethodApp
	// PayMethodPC is the PC payment method (desktop browser).
	PayMethodPC
)

// String returns the string representation of the PayMethod.
func (m PayMethod) String() string {
	switch m {
	case PayMethodJSAPI:
		return "JSAPI"
	case PayMethodNative:
		return "Native"
	case PayMethodH5:
		return "H5"
	case PayMethodApp:
		return "App"
	case PayMethodPC:
		return "PC"
	default:
		return fmt.Sprintf("PayMethod(%d)", int(m))
	}
}

// IsValid reports whether the PayMethod is a known valid value.
func (m PayMethod) IsValid() bool {
	return m >= PayMethodJSAPI && m <= PayMethodPC
}

// OrderStatus represents the status of a payment order.
type OrderStatus int

const (
	// OrderStatusPending indicates the order is awaiting payment.
	OrderStatusPending OrderStatus = iota + 1
	// OrderStatusPaid indicates the order has been successfully paid.
	OrderStatusPaid
	// OrderStatusClosed indicates the order has been closed.
	OrderStatusClosed
	// OrderStatusRefunding indicates the order is being refunded.
	OrderStatusRefunding
)

// String returns the string representation of the OrderStatus.
func (s OrderStatus) String() string {
	switch s {
	case OrderStatusPending:
		return "Pending"
	case OrderStatusPaid:
		return "Paid"
	case OrderStatusClosed:
		return "Closed"
	case OrderStatusRefunding:
		return "Refunding"
	default:
		return fmt.Sprintf("OrderStatus(%d)", int(s))
	}
}

// IsValid reports whether the OrderStatus is a known valid value.
func (s OrderStatus) IsValid() bool {
	return s >= OrderStatusPending && s <= OrderStatusRefunding
}

// RefundStatus represents the status of a refund.
type RefundStatus int

const (
	// RefundStatusProcessing indicates the refund is being processed.
	RefundStatusProcessing RefundStatus = iota + 1
	// RefundStatusSuccess indicates the refund has been completed successfully.
	RefundStatusSuccess
	// RefundStatusClosed indicates the refund has been closed.
	RefundStatusClosed
	// RefundStatusAbnormal indicates the refund encountered an abnormal condition.
	RefundStatusAbnormal
)

// String returns the string representation of the RefundStatus.
func (s RefundStatus) String() string {
	switch s {
	case RefundStatusProcessing:
		return "Processing"
	case RefundStatusSuccess:
		return "Success"
	case RefundStatusClosed:
		return "Closed"
	case RefundStatusAbnormal:
		return "Abnormal"
	default:
		return fmt.Sprintf("RefundStatus(%d)", int(s))
	}
}

// IsValid reports whether the RefundStatus is a known valid value.
func (s RefundStatus) IsValid() bool {
	return s >= RefundStatusProcessing && s <= RefundStatusAbnormal
}
