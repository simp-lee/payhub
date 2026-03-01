package payhub

import "time"

// CreateOrderResponse contains the result of a successful order creation.
// Different fields are populated depending on the payment method used.
type CreateOrderResponse struct {
	// CodeURL is the WeChat Native payment QR code URL (weixin://wxpay/...).
	// Populated when PayMethod is Native (WeChat Pay).
	CodeURL string

	// QRCode is the Alipay precreate QR code content string.
	// Populated when PayMethod is Native (Alipay).
	QRCode string

	// JSAPIParams contains the parameters required by the frontend to invoke
	// WeChat JSAPI payment (e.g., appId, timeStamp, nonceStr, package, signType, paySign).
	// Populated when PayMethod is JSAPI (WeChat Pay).
	JSAPIParams map[string]string

	// H5URL is the redirect URL for H5 payment.
	// Populated when PayMethod is H5 (WeChat Pay).
	H5URL string

	// PayURL is the Alipay redirect URL for browser-based payments.
	// Populated when PayMethod is H5 or PC (Alipay).
	PayURL string

	// AppParams contains the parameters required by the mobile SDK to invoke
	// WeChat App payment (e.g., appid, partnerid, prepayid, package, noncestr, timestamp, sign).
	// Populated when PayMethod is App (WeChat Pay).
	AppParams map[string]string

	// OrderString is the Alipay App payment order string passed to the Alipay mobile SDK.
	// Populated when PayMethod is App (Alipay).
	OrderString string
}

// OrderInfo contains the details of a queried payment order.
type OrderInfo struct {
	// OutTradeNo is the merchant-side unique order number.
	OutTradeNo string

	// TransactionID is the platform-side transaction ID assigned by the payment platform.
	TransactionID string

	// Status is the current status of the order.
	Status OrderStatus

	// Amount is the total order amount in cents.
	Amount int64

	// PaidAmount is the actual paid amount in cents, which may differ from Amount
	// due to discounts or promotions applied by the platform.
	PaidAmount int64

	// PayerOpenID is the payer's OpenID (WeChat) or buyer ID (Alipay).
	PayerOpenID string

	// PaidAt is the time when the payment was completed.
	PaidAt time.Time

	// Attach is the passthrough data originally attached to the order.
	Attach string
}

// RefundResponse contains the result of a refund request.
type RefundResponse struct {
	// OutTradeNo is the merchant-side unique order number of the original transaction.
	OutTradeNo string

	// OutRefundNo is the merchant-side unique refund number.
	OutRefundNo string

	// RefundID is the platform-side refund ID assigned by the payment platform.
	RefundID string

	// RefundAmount is the refund amount in cents.
	RefundAmount int64

	// Status is the current status of the refund.
	Status RefundStatus
}

// RefundInfo contains the detailed information of a queried refund.
type RefundInfo struct {
	// OutTradeNo is the merchant-side unique order number of the original transaction.
	OutTradeNo string

	// OutRefundNo is the merchant-side unique refund number.
	OutRefundNo string

	// RefundID is the platform-side refund ID assigned by the payment platform.
	RefundID string

	// RefundAmount is the refund amount in cents.
	RefundAmount int64

	// Status is the current status of the refund.
	Status RefundStatus

	// SuccessTime is the time when the refund was completed successfully.
	SuccessTime time.Time
}

// NotifyResult contains the parsed data from an asynchronous payment notification.
type NotifyResult struct {
	// OutTradeNo is the merchant-side unique order number.
	OutTradeNo string

	// TransactionID is the platform-side transaction ID assigned by the payment platform.
	TransactionID string

	// Status is the payment status reported by the notification.
	Status OrderStatus

	// Amount is the total order amount in cents.
	Amount int64

	// PaidAmount is the actual paid amount in cents, which may differ from Amount
	// due to discounts or promotions applied by the platform.
	PaidAmount int64

	// PayerOpenID is the payer's OpenID (WeChat) or buyer ID (Alipay).
	PayerOpenID string

	// PaidAt is the time when the payment was completed.
	PaidAt time.Time

	// Attach is the passthrough data originally attached to the order.
	Attach string
}

// RefundNotifyResult contains the parsed data from an asynchronous refund notification.
type RefundNotifyResult struct {
	// OutTradeNo is the merchant-side unique order number of the original transaction.
	OutTradeNo string

	// OutRefundNo is the merchant-side unique refund number.
	OutRefundNo string

	// RefundID is the platform-side refund ID assigned by the payment platform.
	RefundID string

	// RefundAmount is the refund amount in cents.
	RefundAmount int64

	// Status is the refund status reported by the notification.
	Status RefundStatus

	// SuccessTime is the time when the refund was completed successfully.
	SuccessTime time.Time
}
