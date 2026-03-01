package payhub

import (
	"context"
	"net/http"
)

// PaymentProvider defines the unified interface for payment operations.
// All payment platforms (WeChat Pay, Alipay, etc.) implement this interface,
// allowing callers to switch between providers without changing business logic.
type PaymentProvider interface {
	// CreateOrder creates a new payment order on the platform and returns
	// the information needed by the client to initiate the payment flow.
	// The response fields populated depend on the PayMethod specified in the request.
	// For example, Native payment returns a CodeURL or QRCode, while JSAPI returns JSAPIParams.
	CreateOrder(ctx context.Context, req CreateOrderRequest) (*CreateOrderResponse, error)

	// QueryOrder queries the current status and details of an existing order
	// identified by the merchant-side unique order number (outTradeNo).
	// It returns the latest order information from the payment platform.
	QueryOrder(ctx context.Context, outTradeNo string) (*OrderInfo, error)

	// CloseOrder closes an unpaid order identified by the merchant-side unique
	// order number (outTradeNo). Once closed, the order can no longer be paid.
	// It returns an error if the order cannot be closed (e.g., already paid).
	CloseOrder(ctx context.Context, outTradeNo string) error

	// Refund initiates a refund for a previously paid order.
	// The refund may be processed synchronously (Alipay) or asynchronously (WeChat Pay).
	// For asynchronous refunds, the returned RefundResponse.Status will be Processing,
	// and the final result will be delivered via the refund notification callback.
	Refund(ctx context.Context, req RefundRequest) (*RefundResponse, error)

	// QueryRefund queries the current status and details of a refund.
	// Both outTradeNo (the original order number) and outRefundNo (the refund number)
	// are required because some platforms (e.g., Alipay) need the original order number
	// to locate the refund record.
	QueryRefund(ctx context.Context, outTradeNo, outRefundNo string) (*RefundInfo, error)

	// PaymentNotifyHandler returns an http.Handler that processes asynchronous
	// payment result notifications from the platform. The handler verifies the
	// notification signature, parses the payload, and invokes the provided callback
	// with the parsed NotifyResult. It automatically responds to the platform
	// with the appropriate success or failure acknowledgement.
	PaymentNotifyHandler(onPayment func(ctx context.Context, result *NotifyResult) error) http.Handler

	// RefundNotifyHandler returns an http.Handler that processes asynchronous
	// refund result notifications from the platform. The handler verifies the
	// notification signature, parses the payload, and invokes the provided callback
	// with the parsed RefundNotifyResult. It automatically responds to the platform
	// with the appropriate success or failure acknowledgement.
	RefundNotifyHandler(onRefund func(ctx context.Context, result *RefundNotifyResult) error) http.Handler
}
