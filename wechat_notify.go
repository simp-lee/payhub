package payhub

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/wechatpay-apiv3/wechatpay-go/services/payments"
	"github.com/wechatpay-apiv3/wechatpay-go/services/refunddomestic"
)

// PaymentNotifyHandler returns an http.Handler that processes WeChat Pay
// asynchronous payment result notifications. It verifies the notification
// signature, decrypts and parses the payload into a NotifyResult, and
// invokes the provided callback. The handler automatically responds to
// WeChat Pay with the appropriate success or failure acknowledgement.
func (w *wechatPay) PaymentNotifyHandler(onPayment func(ctx context.Context, result *NotifyResult) error) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if onPayment == nil {
			w.opts.logger.Error(ctx, "wechat: payment notification callback is nil")
			writeNotifyError(rw, http.StatusInternalServerError, "payment callback is nil")
			return
		}

		var tx payments.Transaction
		_, err := w.notifyHandler.ParseNotifyRequest(ctx, r, &tx)
		if err != nil {
			w.opts.logger.Error(ctx, "wechat: failed to parse payment notification", "error", err)
			writeNotifyError(rw, wechatNotifyParseStatusCode(err), err.Error())
			return
		}

		result := w.buildNotifyResult(ctx, &tx)

		if err := onPayment(ctx, result); err != nil {
			w.opts.logger.Error(ctx, "wechat: payment notification callback failed", "error", err)
			writeNotifyError(rw, http.StatusInternalServerError, err.Error())
			return
		}

		rw.WriteHeader(http.StatusNoContent)
	})
}

// buildNotifyResult maps a WeChat Pay Transaction to a NotifyResult.
func (w *wechatPay) buildNotifyResult(ctx context.Context, tx *payments.Transaction) *NotifyResult {
	result := &NotifyResult{
		OutTradeNo:    derefString(tx.OutTradeNo),
		TransactionID: derefString(tx.TransactionId),
		Status:        mapTradeState(derefString(tx.TradeState)),
		Attach:        derefString(tx.Attach),
	}

	if tx.Amount != nil {
		result.Amount = derefInt64(tx.Amount.Total)
		result.PaidAmount = derefInt64(tx.Amount.PayerTotal)
	}

	if tx.Payer != nil {
		result.PayerOpenID = derefString(tx.Payer.Openid)
	}

	if tx.SuccessTime != nil && *tx.SuccessTime != "" {
		if t, err := time.Parse(time.RFC3339, *tx.SuccessTime); err == nil {
			result.PaidAt = t
		} else {
			w.opts.logger.Info(ctx, "wechat: failed to parse SuccessTime in notification", "value", *tx.SuccessTime, "error", err)
		}
	}

	return result
}

// notifyErrorResponse is the JSON structure for WeChat Pay notification error responses.
type notifyErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// writeNotifyError writes a JSON error response for a WeChat Pay notification.
func writeNotifyError(rw http.ResponseWriter, statusCode int, message string) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(statusCode)
	_ = json.NewEncoder(rw).Encode(notifyErrorResponse{
		Code:    "FAIL",
		Message: message,
	})
}

func wechatNotifyParseStatusCode(err error) int {
	if err == nil {
		return http.StatusInternalServerError
	}

	message := strings.ToLower(err.Error())
	if strings.Contains(message, "invalid notification") ||
		strings.Contains(message, "unsupported wechatpay-signature-type") ||
		strings.Contains(message, "parse request body error") ||
		strings.Contains(message, "possible invalid notification") ||
		strings.Contains(message, "decrypt error") ||
		strings.Contains(message, "unmarshal plaintext to content failed") {
		return http.StatusBadRequest
	}

	return http.StatusInternalServerError
}

// RefundNotifyHandler returns an http.Handler that processes WeChat Pay
// asynchronous refund result notifications. It verifies the notification
// signature, decrypts and parses the payload into a RefundNotifyResult, and
// invokes the provided callback. The handler automatically responds to
// WeChat Pay with the appropriate success or failure acknowledgement.
func (w *wechatPay) RefundNotifyHandler(onRefund func(ctx context.Context, result *RefundNotifyResult) error) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if onRefund == nil {
			w.opts.logger.Error(ctx, "wechat: refund notification callback is nil")
			writeNotifyError(rw, http.StatusInternalServerError, "refund callback is nil")
			return
		}

		var refund refunddomestic.Refund
		_, err := w.notifyHandler.ParseNotifyRequest(ctx, r, &refund)
		if err != nil {
			w.opts.logger.Error(ctx, "wechat: failed to parse refund notification", "error", err)
			writeNotifyError(rw, wechatNotifyParseStatusCode(err), err.Error())
			return
		}

		result := w.buildRefundNotifyResult(&refund)

		if err := onRefund(ctx, result); err != nil {
			w.opts.logger.Error(ctx, "wechat: refund notification callback failed", "error", err)
			writeNotifyError(rw, http.StatusInternalServerError, err.Error())
			return
		}

		rw.WriteHeader(http.StatusNoContent)
	})
}

// buildRefundNotifyResult maps a WeChat Pay Refund to a RefundNotifyResult.
func (w *wechatPay) buildRefundNotifyResult(refund *refunddomestic.Refund) *RefundNotifyResult {
	result := &RefundNotifyResult{
		OutTradeNo:  derefString(refund.OutTradeNo),
		OutRefundNo: derefString(refund.OutRefundNo),
		RefundID:    derefString(refund.RefundId),
		Status:      mapRefundStatus(refund.Status),
	}

	if refund.Amount != nil {
		result.RefundAmount = derefInt64(refund.Amount.Refund)
	}

	if refund.SuccessTime != nil {
		result.SuccessTime = *refund.SuccessTime
	}

	return result
}
