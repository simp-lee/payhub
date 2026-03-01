package payhub

import (
	"errors"
	"strings"
	"testing"
)

func TestCreateOrderRequest_validate(t *testing.T) {
	validReq := CreateOrderRequest{
		OutTradeNo:  "ORDER001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
	}

	tests := []struct {
		name    string
		modify  func(r *CreateOrderRequest)
		wantErr bool
		wantMsg string
	}{
		{
			name:    "valid native request",
			modify:  func(r *CreateOrderRequest) {},
			wantErr: false,
		},
		{
			name:    "empty OutTradeNo",
			modify:  func(r *CreateOrderRequest) { r.OutTradeNo = "" },
			wantErr: true,
			wantMsg: "OutTradeNo",
		},
		{
			name:    "zero Amount",
			modify:  func(r *CreateOrderRequest) { r.Amount = 0 },
			wantErr: true,
			wantMsg: "Amount",
		},
		{
			name:    "negative Amount",
			modify:  func(r *CreateOrderRequest) { r.Amount = -1 },
			wantErr: true,
			wantMsg: "Amount",
		},
		{
			name:    "empty Description",
			modify:  func(r *CreateOrderRequest) { r.Description = "" },
			wantErr: true,
			wantMsg: "Description",
		},
		{
			name:    "invalid PayMethod",
			modify:  func(r *CreateOrderRequest) { r.PayMethod = PayMethod(0) },
			wantErr: true,
			wantMsg: "PayMethod",
		},
		{
			name:    "empty NotifyURL",
			modify:  func(r *CreateOrderRequest) { r.NotifyURL = "" },
			wantErr: true,
			wantMsg: "NotifyURL",
		},
		{
			name:    "JSAPI without OpenID",
			modify:  func(r *CreateOrderRequest) { r.PayMethod = PayMethodJSAPI },
			wantErr: true,
			wantMsg: "OpenID",
		},
		{
			name: "JSAPI with OpenID",
			modify: func(r *CreateOrderRequest) {
				r.PayMethod = PayMethodJSAPI
				r.OpenID = "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o"
			},
			wantErr: false,
		},
		{
			name:    "H5 without ClientIP",
			modify:  func(r *CreateOrderRequest) { r.PayMethod = PayMethodH5 },
			wantErr: true,
			wantMsg: "ClientIP",
		},
		{
			name: "H5 with ClientIP",
			modify: func(r *CreateOrderRequest) {
				r.PayMethod = PayMethodH5
				r.ClientIP = "127.0.0.1"
			},
			wantErr: false,
		},
		{
			name: "valid with optional fields",
			modify: func(r *CreateOrderRequest) {
				r.ReturnURL = "https://example.com/return"
				r.Attach = "extra-data"
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := validReq // copy
			tt.modify(&req)
			err := req.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				var pe *PayError
				if !errors.As(err, &pe) {
					t.Fatalf("validate() error is not *PayError: %T", err)
				}
				if pe.Kind != ErrKindInvalidParam {
					t.Errorf("PayError.Kind = %v; want %v", pe.Kind, ErrKindInvalidParam)
				}
				if tt.wantMsg != "" && !strings.Contains(pe.Message, tt.wantMsg) {
					t.Errorf("PayError.Message = %q; want to contain %q", pe.Message, tt.wantMsg)
				}
			}
		})
	}
}

func TestRefundRequest_validate(t *testing.T) {
	validReq := RefundRequest{
		OutTradeNo:   "ORDER001",
		OutRefundNo:  "REFUND001",
		RefundAmount: 50,
		TotalAmount:  100,
	}

	tests := []struct {
		name    string
		modify  func(r *RefundRequest)
		wantErr bool
		wantMsg string
	}{
		{
			name:    "valid refund request",
			modify:  func(r *RefundRequest) {},
			wantErr: false,
		},
		{
			name:    "empty OutTradeNo",
			modify:  func(r *RefundRequest) { r.OutTradeNo = "" },
			wantErr: true,
			wantMsg: "OutTradeNo",
		},
		{
			name:    "empty OutRefundNo",
			modify:  func(r *RefundRequest) { r.OutRefundNo = "" },
			wantErr: true,
			wantMsg: "OutRefundNo",
		},
		{
			name:    "zero RefundAmount",
			modify:  func(r *RefundRequest) { r.RefundAmount = 0 },
			wantErr: true,
			wantMsg: "RefundAmount",
		},
		{
			name:    "negative RefundAmount",
			modify:  func(r *RefundRequest) { r.RefundAmount = -1 },
			wantErr: true,
			wantMsg: "RefundAmount",
		},
		{
			name:    "zero TotalAmount",
			modify:  func(r *RefundRequest) { r.TotalAmount = 0 },
			wantErr: true,
			wantMsg: "TotalAmount",
		},
		{
			name:    "negative TotalAmount",
			modify:  func(r *RefundRequest) { r.TotalAmount = -1 },
			wantErr: true,
			wantMsg: "TotalAmount",
		},
		{
			name:    "RefundAmount exceeds TotalAmount",
			modify:  func(r *RefundRequest) { r.RefundAmount = 200 },
			wantErr: true,
			wantMsg: "RefundAmount",
		},
		{
			name:    "RefundAmount equals TotalAmount",
			modify:  func(r *RefundRequest) { r.RefundAmount = 100 },
			wantErr: false,
		},
		{
			name: "with optional fields",
			modify: func(r *RefundRequest) {
				r.Reason = "customer request"
				r.NotifyURL = "https://example.com/refund-notify"
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := validReq // copy
			tt.modify(&req)
			err := req.validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				var pe *PayError
				if !errors.As(err, &pe) {
					t.Fatalf("validate() error is not *PayError: %T", err)
				}
				if pe.Kind != ErrKindInvalidParam {
					t.Errorf("PayError.Kind = %v; want %v", pe.Kind, ErrKindInvalidParam)
				}
				if tt.wantMsg != "" && !strings.Contains(pe.Message, tt.wantMsg) {
					t.Errorf("PayError.Message = %q; want to contain %q", pe.Message, tt.wantMsg)
				}
			}
		})
	}
}
