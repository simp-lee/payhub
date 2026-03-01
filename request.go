package payhub

// CreateOrderRequest contains the parameters for creating a payment order.
type CreateOrderRequest struct {
	// OutTradeNo is the merchant-side unique order number (required).
	OutTradeNo string

	// Amount is the order amount in cents (required, must be > 0).
	Amount int64

	// Description is a brief description of the order (required).
	Description string

	// PayMethod is the payment method to use (required, must be a valid PayMethod).
	PayMethod PayMethod

	// NotifyURL is the callback URL for asynchronous payment notifications (required).
	NotifyURL string

	// OpenID is the user's OpenID, required when PayMethod is JSAPI.
	OpenID string

	// ClientIP is the client's IP address, required when PayMethod is H5.
	ClientIP string

	// ReturnURL is the URL to redirect the user after payment (optional).
	ReturnURL string

	// Attach is additional data attached to the order, returned as-is in notifications (optional).
	Attach string
}

// validate checks that all required fields in CreateOrderRequest are set
// and contain valid values. It returns a *PayError with ErrKindInvalidParam
// if validation fails.
func (r *CreateOrderRequest) validate() error {
	if r == nil {
		return &PayError{Kind: ErrKindInvalidParam, Message: "request is nil"}
	}
	if r.OutTradeNo == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}
	if r.Amount <= 0 {
		return &PayError{Kind: ErrKindInvalidParam, Message: "Amount must be greater than 0"}
	}
	if r.Description == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "Description is required"}
	}
	if !r.PayMethod.IsValid() {
		return &PayError{Kind: ErrKindInvalidParam, Message: "PayMethod is invalid"}
	}
	if r.NotifyURL == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "NotifyURL is required"}
	}
	if r.PayMethod == PayMethodJSAPI && r.OpenID == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OpenID is required for JSAPI payment"}
	}
	if r.PayMethod == PayMethodH5 && r.ClientIP == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "ClientIP is required for H5 payment"}
	}
	return nil
}

// RefundRequest contains the parameters for initiating a refund.
type RefundRequest struct {
	// OutTradeNo is the merchant-side unique order number of the original transaction (required).
	OutTradeNo string

	// OutRefundNo is the merchant-side unique refund number (required).
	OutRefundNo string

	// RefundAmount is the refund amount in cents (required, must be > 0 and <= TotalAmount).
	RefundAmount int64

	// TotalAmount is the total amount of the original order in cents (required, must be > 0).
	TotalAmount int64

	// Reason is the reason for the refund (optional).
	Reason string

	// NotifyURL is the callback URL for asynchronous refund notifications (optional).
	NotifyURL string
}

// validate checks that all required fields in RefundRequest are set
// and contain valid values. It returns a *PayError with ErrKindInvalidParam
// if validation fails.
func (r *RefundRequest) validate() error {
	if r == nil {
		return &PayError{Kind: ErrKindInvalidParam, Message: "request is nil"}
	}
	if r.OutTradeNo == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}
	if r.OutRefundNo == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OutRefundNo is required"}
	}
	if r.RefundAmount <= 0 {
		return &PayError{Kind: ErrKindInvalidParam, Message: "RefundAmount must be greater than 0"}
	}
	if r.TotalAmount <= 0 {
		return &PayError{Kind: ErrKindInvalidParam, Message: "TotalAmount must be greater than 0"}
	}
	if r.RefundAmount > r.TotalAmount {
		return &PayError{Kind: ErrKindInvalidParam, Message: "RefundAmount must not exceed TotalAmount"}
	}
	return nil
}
