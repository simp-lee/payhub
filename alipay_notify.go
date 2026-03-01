package payhub

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/smartwalle/alipay/v3"
)

// PaymentNotifyHandler returns an http.Handler that processes Alipay asynchronous
// payment result notifications. It verifies the notification signature via the SDK,
// parses the payload into a NotifyResult, and invokes the provided callback.
// The handler automatically responds to Alipay with "success" or an error message.
func (a *alipayProvider) PaymentNotifyHandler(onPayment func(ctx context.Context, result *NotifyResult) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if onPayment == nil {
			a.opts.logger.Error(ctx, "alipay: payment notification callback is nil")
			http.Error(w, "payment callback is nil", http.StatusInternalServerError)
			return
		}

		// 1. Parse form data.
		if err := r.ParseForm(); err != nil {
			a.opts.logger.Error(ctx, "alipay: failed to parse form", "error", err)
			http.Error(w, "failed to parse form: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 2. Verify signature and decode notification.
		notification, err := a.client.DecodeNotification(ctx, r.Form)
		if err != nil {
			a.opts.logger.Error(ctx, "alipay: failed to decode notification", "error", err)
			http.Error(w, "failed to verify notification: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 3. Compatibility fallback: populate BuyerOpenId from form value.
		// Current SDK behavior may not reliably populate this field, so keep explicit backfill.
		notification.BuyerOpenId = r.Form.Get("buyer_open_id")

		// 4. Map Notification → NotifyResult.
		result := &NotifyResult{
			OutTradeNo:    notification.OutTradeNo,
			TransactionID: notification.TradeNo,
			Status:        mapAlipayTradeStatus(notification.TradeStatus),
			PayerOpenID:   notification.BuyerOpenId,
			Attach:        notification.PassbackParams,
		}

		// Convert TotalAmount (yuan string) → cents.
		if notification.TotalAmount != "" {
			amount, err := YuanToCents(notification.TotalAmount)
			if err != nil {
				a.opts.logger.Error(ctx, "alipay: invalid total_amount in notification",
					"value", notification.TotalAmount, "error", err)
				http.Error(w, "invalid total_amount: "+err.Error(), http.StatusBadRequest)
				return
			} else {
				result.Amount = amount
			}
		}

		// Convert BuyerPayAmount (yuan string) → cents. May be empty.
		if notification.BuyerPayAmount != "" {
			paidAmount, err := YuanToCents(notification.BuyerPayAmount)
			if err != nil {
				a.opts.logger.Error(ctx, "alipay: invalid buyer_pay_amount in notification",
					"value", notification.BuyerPayAmount, "error", err)
				http.Error(w, "invalid buyer_pay_amount: "+err.Error(), http.StatusBadRequest)
				return
			} else {
				result.PaidAmount = paidAmount
			}
		}

		// Parse GmtPayment as time.Time in Asia/Shanghai.
		if notification.GmtPayment != "" {
			paidAt, err := time.ParseInLocation("2006-01-02 15:04:05", notification.GmtPayment, getShanghaiLocation())
			if err != nil {
				a.opts.logger.Error(ctx, "alipay: invalid gmt_payment in notification",
					"value", notification.GmtPayment, "error", err)
				// Continue with zero time.
			} else {
				result.PaidAt = paidAt
			}
		}

		// 5. Invoke the callback.
		if err := onPayment(ctx, result); err != nil {
			a.opts.logger.Error(ctx, "alipay: payment notification callback failed", "error", err)
			http.Error(w, fmt.Sprintf("callback error: %s", err.Error()), http.StatusInternalServerError)
			return
		}

		// 6. Acknowledge the notification to Alipay.
		alipay.ACKNotification(w)
	})
}

// RefundNotifyHandler returns an http.Handler that processes Alipay asynchronous
// notifications containing refund information. Alipay does not send dedicated
// refund notifications; instead, a full refund triggers a TRADE_CLOSED notification.
// This handler parses such notifications, extracts refund-related fields
// (refund_fee, out_biz_no, gmt_refund), and maps them to a RefundNotifyResult.
func (a *alipayProvider) RefundNotifyHandler(onRefund func(ctx context.Context, result *RefundNotifyResult) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if onRefund == nil {
			a.opts.logger.Error(ctx, "alipay: refund notification callback is nil")
			http.Error(w, "refund callback is nil", http.StatusInternalServerError)
			return
		}

		// 1. Parse form data.
		if err := r.ParseForm(); err != nil {
			a.opts.logger.Error(ctx, "alipay: failed to parse refund notification form", "error", err)
			http.Error(w, "failed to parse form: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 2. Verify signature and decode notification.
		notification, err := a.client.DecodeNotification(ctx, r.Form)
		if err != nil {
			a.opts.logger.Error(ctx, "alipay: failed to decode refund notification", "error", err)
			http.Error(w, "failed to verify notification: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 3. Map Notification → RefundNotifyResult.
		result := &RefundNotifyResult{
			OutTradeNo:  notification.OutTradeNo,
			OutRefundNo: r.Form.Get("out_biz_no"),
			RefundID:    notification.TradeNo,
		}
		refundFee := r.Form.Get("refund_fee")
		refundStatus := strings.ToUpper(strings.TrimSpace(r.Form.Get("refund_status")))
		refundTime := r.Form.Get("gmt_refund")
		if refundTime == "" {
			refundTime = r.Form.Get("gmt_close")
		}

		// Determine refund status using conservative semantics to avoid false-positive
		// refund success. gmt_close is only a display-time fallback and is not
		// considered success evidence by itself.
		result.Status = RefundStatusProcessing
		hasParsedRefundFee := false

		// Extract refund_fee from form (the SDK Notification struct may not populate it).
		if refundFee != "" {
			amount, err := YuanToCents(refundFee)
			if err != nil {
				a.opts.logger.Error(ctx, "alipay: invalid refund_fee in notification",
					"value", refundFee, "error", err)
			} else {
				result.RefundAmount = amount
				hasParsedRefundFee = true
			}
		}

		var hasExplicitRefundSuccessEvidence bool
		if refundStatus != "" {
			hasExplicitRefundSuccessEvidence = refundStatus == "REFUND_SUCCESS"
		} else {
			hasExplicitRefundSuccessEvidence = hasParsedRefundFee && result.OutRefundNo != ""
		}

		if notification.TradeStatus == alipay.TradeStatusClosed && hasExplicitRefundSuccessEvidence {
			result.Status = RefundStatusSuccess
		}

		// Parse refund time: prefer gmt_refund, fall back to gmt_close.
		// Only set SuccessTime when status is success to keep field semantics consistent.
		if result.Status == RefundStatusSuccess && refundTime != "" {
			t, err := time.ParseInLocation("2006-01-02 15:04:05", refundTime, getShanghaiLocation())
			if err != nil {
				a.opts.logger.Error(ctx, "alipay: invalid refund time in notification",
					"value", refundTime, "error", err)
			} else {
				result.SuccessTime = t
			}
		}

		// 4. Invoke the callback.
		if err := onRefund(ctx, result); err != nil {
			a.opts.logger.Error(ctx, "alipay: refund notification callback failed", "error", err)
			http.Error(w, fmt.Sprintf("callback error: %s", err.Error()), http.StatusInternalServerError)
			return
		}

		// 5. Acknowledge the notification to Alipay.
		alipay.ACKNotification(w)
	})
}
