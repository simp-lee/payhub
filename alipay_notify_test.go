package payhub

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// testAlipaySignFormValues signs the given url.Values using RSA SHA-256 (RSA2),
// matching the signature algorithm used by the Alipay SDK's VerifySign.
// It sorts key=value pairs alphabetically (excluding "sign", "sign_type", "alipay_cert_sn"),
// joins them with "&", signs, and sets the "sign" field in the values.
func testAlipaySignFormValues(t *testing.T, values url.Values, key *rsa.PrivateKey) {
	t.Helper()

	// Build the signing string: sort keys, exclude sign/sign_type/alipay_cert_sn,
	// skip empty values (matching nsign DefaultEncoder behavior).
	ignoreKeys := map[string]bool{
		"sign":           true,
		"sign_type":      true,
		"alipay_cert_sn": true,
	}

	var pairs []string
	for k := range values {
		if ignoreKeys[k] {
			continue
		}
		for _, v := range values[k] {
			v = strings.TrimSpace(v)
			if len(v) > 0 {
				pairs = append(pairs, k+"="+v)
			}
		}
	}
	sort.Strings(pairs)

	var buf bytes.Buffer
	buf.WriteString(strings.Join(pairs, "&"))

	hash := sha256.Sum256(buf.Bytes())
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatalf("sign form values: %v", err)
	}
	values.Set("sign", base64.StdEncoding.EncodeToString(sig))
}

// testNewAlipayProviderForNotify creates an alipayProvider with a known key pair,
// suitable for testing notification handling.
func testNewAlipayProviderForNotify(t *testing.T, opts ...Option) (*alipayProvider, *rsa.PrivateKey) {
	t.Helper()
	privateKeyPEM, key := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}
	p, err := NewAlipay(cfg, opts...)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return p.(*alipayProvider), key
}

// testBuildAlipayNotifyForm builds a url.Values representing a typical Alipay
// payment notification. The returned values are NOT yet signed; call
// testAlipaySignFormValues to add a valid signature.
func testBuildAlipayNotifyForm() url.Values {
	v := url.Values{}
	v.Set("app_id", "2021000000000001")
	v.Set("out_trade_no", "ORDER001")
	v.Set("trade_no", "2026022822001400001")
	v.Set("trade_status", "TRADE_SUCCESS")
	v.Set("total_amount", "10.50")
	v.Set("buyer_pay_amount", "10.00")
	v.Set("buyer_open_id", "oAlipay_buyer_open_id_123")
	v.Set("gmt_payment", "2026-02-28 12:30:45")
	v.Set("passback_params", "attach_data")
	v.Set("sign_type", "RSA2")
	v.Set("notify_type", "trade_status_sync")
	v.Set("notify_id", "notify_id_123")
	return v
}

func TestAlipayPaymentNotifyHandler_Success(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if rr.Body.String() != "success" {
		t.Errorf("body=%q; want %q", rr.Body.String(), "success")
	}

	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.OutTradeNo != "ORDER001" {
		t.Errorf("OutTradeNo=%q; want %q", received.OutTradeNo, "ORDER001")
	}
	if received.TransactionID != "2026022822001400001" {
		t.Errorf("TransactionID=%q; want %q", received.TransactionID, "2026022822001400001")
	}
	if received.Status != OrderStatusPaid {
		t.Errorf("Status=%v; want %v", received.Status, OrderStatusPaid)
	}
	if received.Amount != 1050 {
		t.Errorf("Amount=%d; want %d", received.Amount, 1050)
	}
	if received.PaidAmount != 1000 {
		t.Errorf("PaidAmount=%d; want %d", received.PaidAmount, 1000)
	}
	if received.PayerOpenID != "oAlipay_buyer_open_id_123" {
		t.Errorf("PayerOpenID=%q; want %q", received.PayerOpenID, "oAlipay_buyer_open_id_123")
	}
	if received.Attach != "attach_data" {
		t.Errorf("Attach=%q; want %q", received.Attach, "attach_data")
	}

	wantPaidAt := time.Date(2026, 2, 28, 12, 30, 45, 0, getShanghaiLocation())
	if !received.PaidAt.Equal(wantPaidAt) {
		t.Errorf("PaidAt=%v; want %v", received.PaidAt, wantPaidAt)
	}
}

func TestAlipayPaymentNotifyHandler_BuyerOpenIdCompatibilityFallback(t *testing.T) {
	// Verify that BuyerOpenId is populated from form data as a compatibility fallback.
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	values.Set("buyer_open_id", "manual_fix_open_id_456")
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d", rr.Code, http.StatusOK)
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.PayerOpenID != "manual_fix_open_id_456" {
		t.Errorf("PayerOpenID=%q; want %q", received.PayerOpenID, "manual_fix_open_id_456")
	}
}

func TestAlipayPaymentNotifyHandler_TradeStatusMapping(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	tests := []struct {
		name       string
		status     string
		wantStatus OrderStatus
	}{
		{"WAIT_BUYER_PAY", "WAIT_BUYER_PAY", OrderStatusPending},
		{"TRADE_SUCCESS", "TRADE_SUCCESS", OrderStatusPaid},
		{"TRADE_FINISHED", "TRADE_FINISHED", OrderStatusPaid},
		{"TRADE_CLOSED", "TRADE_CLOSED", OrderStatusClosed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := testBuildAlipayNotifyForm()
			values.Set("trade_status", tt.status)
			testAlipaySignFormValues(t, values, key)

			var received *NotifyResult
			handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
				received = result
				return nil
			})

			body := values.Encode()
			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
			}
			if received == nil {
				t.Fatal("callback was not invoked")
			}
			if received.Status != tt.wantStatus {
				t.Errorf("Status=%v; want %v", received.Status, tt.wantStatus)
			}
		})
	}
}

func TestAlipayPaymentNotifyHandler_InvalidSignature(t *testing.T) {
	ap, _ := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	// Set an invalid signature.
	values.Set("sign", base64.StdEncoding.EncodeToString([]byte("invalid-signature")))

	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		t.Error("callback should not be invoked on invalid signature")
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestAlipayPaymentNotifyHandler_CallbackError(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	testAlipaySignFormValues(t, values, key)

	callbackErr := errors.New("database unavailable")
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		return callbackErr
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(rr.Body.String(), "database unavailable") {
		t.Errorf("body=%q; want substring %q", rr.Body.String(), "database unavailable")
	}
}

func TestAlipayPaymentNotifyHandler_NilCallback(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	testAlipaySignFormValues(t, values, key)

	handler := ap.PaymentNotifyHandler(nil)

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(rr.Body.String(), "callback is nil") {
		t.Errorf("body=%q; want contains %q", rr.Body.String(), "callback is nil")
	}
}

func TestAlipayPaymentNotifyHandler_EmptyOptionalFields(t *testing.T) {
	// Test with empty BuyerPayAmount and GmtPayment.
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	values.Del("buyer_pay_amount")
	values.Del("gmt_payment")
	values.Del("buyer_open_id")
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.PaidAmount != 0 {
		t.Errorf("PaidAmount=%d; want 0", received.PaidAmount)
	}
	if !received.PaidAt.IsZero() {
		t.Errorf("PaidAt=%v; want zero", received.PaidAt)
	}
	if received.PayerOpenID != "" {
		t.Errorf("PayerOpenID=%q; want empty", received.PayerOpenID)
	}
}

func TestAlipayPaymentNotifyHandler_InvalidAmountRejected(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	var loggedErrors []string
	logger := &testLogger{
		errorFn: func(msg string, keysAndValues ...interface{}) {
			loggedErrors = append(loggedErrors, fmt.Sprintf("%s: %v", msg, keysAndValues))
		},
	}
	ap.opts.logger = logger

	values := testBuildAlipayNotifyForm()
	values.Set("total_amount", "invalid")
	values.Set("buyer_pay_amount", "also-invalid")
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusBadRequest, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "invalid total_amount") {
		t.Errorf("body=%q; want contains %q", rr.Body.String(), "invalid total_amount")
	}
	if received != nil {
		t.Fatal("callback should not be invoked when amount parsing fails")
	}
	if len(loggedErrors) < 1 {
		t.Errorf("expected at least 1 logged error, got %d", len(loggedErrors))
	}
}

func TestAlipayPaymentNotifyHandler_InvalidBuyerPayAmountRejected(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayNotifyForm()
	values.Set("buyer_pay_amount", "invalid")
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusBadRequest, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "invalid buyer_pay_amount") {
		t.Errorf("body=%q; want contains %q", rr.Body.String(), "invalid buyer_pay_amount")
	}
	if received != nil {
		t.Fatal("callback should not be invoked when buyer_pay_amount parsing fails")
	}
}

func TestAlipayPaymentNotifyHandler_WithLogger(t *testing.T) {
	var loggedErrors []string
	logger := &testLogger{
		errorFn: func(msg string, keysAndValues ...interface{}) {
			loggedErrors = append(loggedErrors, msg)
		},
	}

	ap, _ := testNewAlipayProviderForNotify(t, WithLogger(logger))

	// Send a request with invalid signature to trigger logging.
	values := testBuildAlipayNotifyForm()
	values.Set("sign", "invalid")

	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
	if len(loggedErrors) == 0 {
		t.Error("expected at least one logged error")
	}
}

// testBuildAlipayRefundNotifyForm builds a url.Values representing a typical Alipay
// TRADE_CLOSED notification that occurs after a full refund.
func testBuildAlipayRefundNotifyForm() url.Values {
	v := url.Values{}
	v.Set("app_id", "2021000000000001")
	v.Set("out_trade_no", "ORDER001")
	v.Set("trade_no", "2026022822001400001")
	v.Set("trade_status", "TRADE_CLOSED")
	v.Set("total_amount", "10.50")
	v.Set("refund_fee", "10.50")
	v.Set("out_biz_no", "REFUND001")
	v.Set("gmt_refund", "2026-02-28 13:00:00")
	v.Set("gmt_close", "2026-02-28 13:00:05")
	v.Set("sign_type", "RSA2")
	v.Set("notify_type", "trade_status_sync")
	v.Set("notify_id", "notify_id_refund_123")
	return v
}

func TestAlipayRefundNotifyHandler_Success(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if rr.Body.String() != "success" {
		t.Errorf("body=%q; want %q", rr.Body.String(), "success")
	}

	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.OutTradeNo != "ORDER001" {
		t.Errorf("OutTradeNo=%q; want %q", received.OutTradeNo, "ORDER001")
	}
	if received.OutRefundNo != "REFUND001" {
		t.Errorf("OutRefundNo=%q; want %q", received.OutRefundNo, "REFUND001")
	}
	if received.RefundID != "2026022822001400001" {
		t.Errorf("RefundID=%q; want %q", received.RefundID, "2026022822001400001")
	}
	if received.RefundAmount != 1050 {
		t.Errorf("RefundAmount=%d; want %d", received.RefundAmount, 1050)
	}
	if received.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusSuccess)
	}

	wantTime := time.Date(2026, 2, 28, 13, 0, 0, 0, getShanghaiLocation())
	if !received.SuccessTime.Equal(wantTime) {
		t.Errorf("SuccessTime=%v; want %v", received.SuccessTime, wantTime)
	}
}

func TestAlipayRefundNotifyHandler_NonClosedStatus(t *testing.T) {
	// When trade_status is not TRADE_CLOSED, refund status should be Processing.
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Set("trade_status", "TRADE_SUCCESS")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
	if !received.SuccessTime.IsZero() {
		t.Errorf("SuccessTime=%v; want zero", received.SuccessTime)
	}
}

func TestAlipayRefundNotifyHandler_InvalidSignature(t *testing.T) {
	ap, _ := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Set("sign", base64.StdEncoding.EncodeToString([]byte("invalid-signature")))

	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		t.Error("callback should not be invoked on invalid signature")
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestAlipayRefundNotifyHandler_CallbackError(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	testAlipaySignFormValues(t, values, key)

	callbackErr := errors.New("database unavailable")
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		return callbackErr
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(rr.Body.String(), "database unavailable") {
		t.Errorf("body=%q; want substring %q", rr.Body.String(), "database unavailable")
	}
}

func TestAlipayRefundNotifyHandler_NilCallback(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	testAlipaySignFormValues(t, values, key)

	handler := ap.RefundNotifyHandler(nil)

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(rr.Body.String(), "callback is nil") {
		t.Errorf("body=%q; want contains %q", rr.Body.String(), "callback is nil")
	}
}

func TestAlipayRefundNotifyHandler_EmptyRefundFields(t *testing.T) {
	// Without refund evidence, TRADE_CLOSED should stay in Processing.
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("refund_fee")
	values.Del("out_biz_no")
	values.Del("gmt_refund")
	values.Del("gmt_close")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.OutRefundNo != "" {
		t.Errorf("OutRefundNo=%q; want empty", received.OutRefundNo)
	}
	if received.RefundAmount != 0 {
		t.Errorf("RefundAmount=%d; want 0", received.RefundAmount)
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
	if !received.SuccessTime.IsZero() {
		t.Errorf("SuccessTime=%v; want zero", received.SuccessTime)
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithoutRefundEvidence(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("out_biz_no")
	values.Del("refund_fee")
	values.Del("gmt_refund")
	values.Del("gmt_close")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithRefundEvidence(t *testing.T) {
	testCases := []struct {
		name      string
		mutate    func(v url.Values)
		wantError string
	}{
		{
			name: "refund_fee and out_biz_no",
			mutate: func(v url.Values) {
				v.Del("gmt_refund")
				v.Del("gmt_close")
			},
		},
		{
			name: "refund_status only",
			mutate: func(v url.Values) {
				v.Del("refund_fee")
				v.Del("out_biz_no")
				v.Del("gmt_refund")
				v.Del("gmt_close")
				v.Set("refund_status", "REFUND_SUCCESS")
			},
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ap, key := testNewAlipayProviderForNotify(t)

			values := testBuildAlipayRefundNotifyForm()
			tc.mutate(values)
			testAlipaySignFormValues(t, values, key)

			var received *RefundNotifyResult
			handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
				received = result
				return nil
			})

			body := values.Encode()
			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
			}
			if received == nil {
				t.Fatal("callback was not invoked")
			}
			if received.Status != RefundStatusSuccess {
				t.Errorf("Status=%v; want %v", received.Status, RefundStatusSuccess)
			}
		})
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithNonSuccessRefundStatus(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Set("refund_status", "REFUND_FAIL")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
}

func TestAlipayRefundNotifyHandler_NonSuccessRefundStatusWithFallbackEvidenceShouldStayProcessing(t *testing.T) {
	testCases := []struct {
		name         string
		refundStatus string
	}{
		{name: "REFUND_PROCESSING", refundStatus: "REFUND_PROCESSING"},
		{name: "unknown status", refundStatus: "REFUND_UNKNOWN"},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ap, key := testNewAlipayProviderForNotify(t)

			values := testBuildAlipayRefundNotifyForm()
			values.Set("refund_status", tc.refundStatus)
			// Keep refund_fee + out_biz_no as fallback evidence; explicit non-success
			// refund_status must still prevent Success.
			testAlipaySignFormValues(t, values, key)

			var received *RefundNotifyResult
			handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
				received = result
				return nil
			})

			body := values.Encode()
			req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()

			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
			}
			if received == nil {
				t.Fatal("callback was not invoked")
			}
			if received.Status != RefundStatusProcessing {
				t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
			}
			if !received.SuccessTime.IsZero() {
				t.Errorf("SuccessTime=%v; want zero", received.SuccessTime)
			}
		})
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithOnlyGmtCloseShouldStayProcessing(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("refund_fee")
	values.Del("out_biz_no")
	values.Del("gmt_refund")
	values.Del("refund_status")
	// keep gmt_close only
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
	if !received.SuccessTime.IsZero() {
		t.Errorf("SuccessTime=%v; want zero", received.SuccessTime)
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithRefundStatusSuccessShouldBeSuccess(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("refund_fee")
	values.Del("out_biz_no")
	values.Del("gmt_refund")
	values.Del("gmt_close")
	values.Set("refund_status", "REFUND_SUCCESS")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusSuccess)
	}
}

func TestAlipayRefundNotifyHandler_ClosedWithFailedRefundStatusAndNoOtherEvidence(t *testing.T) {
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("refund_fee")
	values.Del("out_biz_no")
	values.Del("gmt_refund")
	values.Del("gmt_close")
	values.Set("refund_status", "REFUND_FAIL")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", received.Status, RefundStatusProcessing)
	}
	if !received.SuccessTime.IsZero() {
		t.Errorf("SuccessTime=%v; want zero", received.SuccessTime)
	}
}

func TestAlipayRefundNotifyHandler_GmtRefundFallbackToGmtClose(t *testing.T) {
	// When gmt_refund is empty but gmt_close is set, use gmt_close as SuccessTime.
	ap, key := testNewAlipayProviderForNotify(t)

	values := testBuildAlipayRefundNotifyForm()
	values.Del("gmt_refund")
	// gmt_close is already set in testBuildAlipayRefundNotifyForm
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}

	wantTime := time.Date(2026, 2, 28, 13, 0, 5, 0, getShanghaiLocation())
	if !received.SuccessTime.Equal(wantTime) {
		t.Errorf("SuccessTime=%v; want %v", received.SuccessTime, wantTime)
	}
}

func TestAlipayPaymentNotifyHandler_ParseFormError(t *testing.T) {
	ap, _ := testNewAlipayProviderForNotify(t)

	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		t.Error("callback should not be invoked on parse error")
		return nil
	})

	// Use a GET request with malformed query to trigger ParseForm error.
	req := httptest.NewRequest(http.MethodGet, "/notify?%gh&%ij", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
}

func TestAlipayPaymentNotifyHandler_InvalidGmtPayment(t *testing.T) {
	// If gmt_payment is non-empty but unparseable, handler should log and continue with zero PaidAt.
	ap, key := testNewAlipayProviderForNotify(t)

	var loggedErrors []string
	logger := &testLogger{
		errorFn: func(msg string, keysAndValues ...interface{}) {
			loggedErrors = append(loggedErrors, msg)
		},
	}
	ap.opts.logger = logger

	values := testBuildAlipayNotifyForm()
	values.Set("gmt_payment", "not-a-timestamp")
	testAlipaySignFormValues(t, values, key)

	var received *NotifyResult
	handler := ap.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if !received.PaidAt.IsZero() {
		t.Errorf("PaidAt=%v; want zero for invalid gmt_payment", received.PaidAt)
	}
	found := false
	for _, msg := range loggedErrors {
		if strings.Contains(msg, "gmt_payment") {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error log about invalid gmt_payment")
	}
}

func TestAlipayRefundNotifyHandler_InvalidRefundFee(t *testing.T) {
	// If refund_fee is non-empty but unparseable, handler should log and continue with 0 amount.
	ap, key := testNewAlipayProviderForNotify(t)

	var loggedErrors []string
	logger := &testLogger{
		errorFn: func(msg string, keysAndValues ...interface{}) {
			loggedErrors = append(loggedErrors, msg)
		},
	}
	ap.opts.logger = logger

	values := testBuildAlipayRefundNotifyForm()
	values.Set("refund_fee", "not-a-number")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if received.RefundAmount != 0 {
		t.Errorf("RefundAmount=%d; want 0 for invalid refund_fee", received.RefundAmount)
	}
	found := false
	for _, msg := range loggedErrors {
		if strings.Contains(msg, "refund_fee") {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error log about invalid refund_fee")
	}
}

func TestAlipayRefundNotifyHandler_InvalidRefundTime(t *testing.T) {
	// If gmt_refund is non-empty but unparseable, handler should log and continue with zero SuccessTime.
	ap, key := testNewAlipayProviderForNotify(t)

	var loggedErrors []string
	logger := &testLogger{
		errorFn: func(msg string, keysAndValues ...interface{}) {
			loggedErrors = append(loggedErrors, msg)
		},
	}
	ap.opts.logger = logger

	values := testBuildAlipayRefundNotifyForm()
	values.Set("gmt_refund", "not-a-timestamp")
	testAlipaySignFormValues(t, values, key)

	var received *RefundNotifyResult
	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		received = result
		return nil
	})

	body := values.Encode()
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d; want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if received == nil {
		t.Fatal("callback was not invoked")
	}
	if !received.SuccessTime.IsZero() {
		t.Errorf("SuccessTime=%v; want zero for invalid time", received.SuccessTime)
	}
	found := false
	for _, msg := range loggedErrors {
		if strings.Contains(msg, "refund time") {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected error log about invalid refund time")
	}
}

func TestAlipayRefundNotifyHandler_ParseFormError(t *testing.T) {
	ap, _ := testNewAlipayProviderForNotify(t)

	handler := ap.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		t.Error("callback should not be invoked on parse error")
		return nil
	})

	// Use a GET request with malformed query to trigger ParseForm error.
	req := httptest.NewRequest(http.MethodGet, "/notify?%gh&%ij", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
}
