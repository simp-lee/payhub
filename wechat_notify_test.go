package payhub

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wechatpay-apiv3/wechatpay-go/core"
	"github.com/wechatpay-apiv3/wechatpay-go/core/auth/verifiers"
	"github.com/wechatpay-apiv3/wechatpay-go/core/notify"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments"
	"github.com/wechatpay-apiv3/wechatpay-go/services/refunddomestic"
	"github.com/wechatpay-apiv3/wechatpay-go/utils"
)

// testNewWechatPayWithNotifyHandler creates a wechatPay with a real notify handler
// backed by test keys, suitable for testing notification handling paths.
func testNewWechatPayWithNotifyHandler(t *testing.T, opts ...Option) *wechatPay {
	t.Helper()
	_, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	wechatPayCert, err := utils.LoadCertificate(certPEM)
	if err != nil {
		t.Fatalf("load certificate: %v", err)
	}

	// APIv3Key must be exactly 32 bytes for AES-256-GCM.
	apiV3Key := "01234567890123456789012345678901"

	certMap := core.NewCertificateMapWithList([]*x509.Certificate{wechatPayCert})
	verifier := verifiers.NewSHA256WithRSAVerifier(certMap)
	handler, err := notify.NewRSANotifyHandler(apiV3Key, verifier)
	if err != nil {
		t.Fatalf("create notify handler: %v", err)
	}

	return &wechatPay{
		notifyHandler: handler,
		config: WechatPayConfig{
			AppID: "wx_test_appid",
			MchID: "1234567890",
		},
		opts: applyOptions(opts),
	}
}

func TestBuildNotifyResult(t *testing.T) {
	wp := &wechatPay{opts: applyOptions(nil)}

	t.Run("all fields populated", func(t *testing.T) {
		tx := &payments.Transaction{
			OutTradeNo:    core.String("order001"),
			TransactionId: core.String("txn_123"),
			TradeState:    core.String("SUCCESS"),
			Attach:        core.String("extra-data"),
			Amount: &payments.TransactionAmount{
				Total:      core.Int64(1000),
				PayerTotal: core.Int64(900),
			},
			Payer: &payments.TransactionPayer{
				Openid: core.String("oOpenID123"),
			},
			SuccessTime: core.String("2026-02-28T12:00:00+08:00"),
		}

		result := wp.buildNotifyResult(context.Background(), tx)

		wantTime, _ := time.Parse(time.RFC3339, "2026-02-28T12:00:00+08:00")
		want := NotifyResult{
			OutTradeNo:    "order001",
			TransactionID: "txn_123",
			Status:        OrderStatusPaid,
			Attach:        "extra-data",
			Amount:        1000,
			PaidAmount:    900,
			PayerOpenID:   "oOpenID123",
			PaidAt:        wantTime,
		}
		if !reflect.DeepEqual(*result, want) {
			t.Errorf("buildNotifyResult() mismatch:\ngot  %+v\nwant %+v", *result, want)
		}
	})

	t.Run("nil Amount Payer and SuccessTime", func(t *testing.T) {
		tx := &payments.Transaction{
			OutTradeNo: core.String("order002"),
			TradeState: core.String("NOTPAY"),
		}

		result := wp.buildNotifyResult(context.Background(), tx)

		want := NotifyResult{
			OutTradeNo: "order002",
			Status:     OrderStatusPending,
		}
		if !reflect.DeepEqual(*result, want) {
			t.Errorf("buildNotifyResult() mismatch:\ngot  %+v\nwant %+v", *result, want)
		}
	})

	t.Run("unparseable SuccessTime logs and returns zero PaidAt", func(t *testing.T) {
		var logged bool
		logger := &testLogger{
			infoFn: func(msg string, kv ...interface{}) {
				if strings.Contains(msg, "failed to parse SuccessTime") {
					logged = true
				}
			},
		}
		wpWithLogger := &wechatPay{opts: applyOptions([]Option{WithLogger(logger)})}

		tx := &payments.Transaction{
			OutTradeNo:  core.String("order003"),
			TradeState:  core.String("SUCCESS"),
			SuccessTime: core.String("not-a-timestamp"),
		}

		result := wpWithLogger.buildNotifyResult(context.Background(), tx)

		if !result.PaidAt.IsZero() {
			t.Errorf("PaidAt=%v; want zero for unparseable time", result.PaidAt)
		}
		if !logged {
			t.Error("expected logger.Info to be called for parse failure")
		}
	})

	t.Run("empty SuccessTime string", func(t *testing.T) {
		tx := &payments.Transaction{
			OutTradeNo:  core.String("order004"),
			TradeState:  core.String("NOTPAY"),
			SuccessTime: core.String(""),
		}

		result := wp.buildNotifyResult(context.Background(), tx)

		if !result.PaidAt.IsZero() {
			t.Errorf("PaidAt=%v; want zero for empty SuccessTime", result.PaidAt)
		}
	})
}

func TestWriteNotifyError(t *testing.T) {
	t.Run("bad request", func(t *testing.T) {
		rr := httptest.NewRecorder()
		writeNotifyError(rr, http.StatusBadRequest, "signature verification failed")

		if rr.Code != http.StatusBadRequest {
			t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
		}
		if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type=%q; want %q", ct, "application/json")
		}
		var body notifyErrorResponse
		if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Code != "FAIL" {
			t.Errorf("code=%q; want %q", body.Code, "FAIL")
		}
		if body.Message != "signature verification failed" {
			t.Errorf("message=%q; want %q", body.Message, "signature verification failed")
		}
	})

	t.Run("internal server error", func(t *testing.T) {
		rr := httptest.NewRecorder()
		writeNotifyError(rr, http.StatusInternalServerError, "database error")

		if rr.Code != http.StatusInternalServerError {
			t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
		}
		var body notifyErrorResponse
		if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Code != "FAIL" {
			t.Errorf("code=%q; want %q", body.Code, "FAIL")
		}
		if body.Message != "database error" {
			t.Errorf("message=%q; want %q", body.Message, "database error")
		}
	})
}

func TestPaymentNotifyHandler_ParseError(t *testing.T) {
	var errorLogged bool
	logger := &testLogger{
		errorFn: func(msg string, kv ...interface{}) {
			if strings.Contains(msg, "failed to parse payment notification") {
				errorLogged = true
			}
		},
	}
	wp := testNewWechatPayWithNotifyHandler(t, WithLogger(logger))

	callbackCalled := false
	handler := wp.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		callbackCalled = true
		return nil
	})

	// Send a request without proper WeChat Pay signature headers — ParseNotifyRequest fails.
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type=%q; want %q", ct, "application/json")
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message == "" {
		t.Error("message should not be empty")
	}
	if callbackCalled {
		t.Error("callback should not be called on parse error")
	}
	if !errorLogged {
		t.Error("expected error to be logged for parse failure")
	}
}

func TestPaymentNotifyHandler_NilCallback(t *testing.T) {
	wp := &wechatPay{opts: applyOptions(nil)}
	handler := wp.PaymentNotifyHandler(nil)

	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message != "payment callback is nil" {
		t.Errorf("message=%q; want %q", body.Message, "payment callback is nil")
	}
}

func TestPaymentNotifyHandler_ParseErrorInternalReturnsServerError(t *testing.T) {
	wp := &wechatPay{
		notifyHandler: &mockNotifyParser{
			parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
				return nil, errors.New("read request body err: io failure")
			},
		},
		opts: applyOptions(nil),
	}

	handler := wp.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error { return nil })
	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
}

func TestBuildRefundNotifyResult(t *testing.T) {
	wp := &wechatPay{opts: applyOptions(nil)}

	t.Run("all fields populated", func(t *testing.T) {
		successTime := time.Date(2026, 2, 28, 12, 0, 0, 0, time.FixedZone("CST", 8*3600))
		refund := &refunddomestic.Refund{
			OutTradeNo:  core.String("order001"),
			OutRefundNo: core.String("refund001"),
			RefundId:    core.String("rf_123"),
			Status:      refunddomestic.STATUS_SUCCESS.Ptr(),
			Amount: &refunddomestic.Amount{
				Refund: core.Int64(500),
			},
			SuccessTime: &successTime,
		}

		result := wp.buildRefundNotifyResult(refund)

		if result.OutTradeNo != "order001" {
			t.Errorf("OutTradeNo=%q; want %q", result.OutTradeNo, "order001")
		}
		if result.OutRefundNo != "refund001" {
			t.Errorf("OutRefundNo=%q; want %q", result.OutRefundNo, "refund001")
		}
		if result.RefundID != "rf_123" {
			t.Errorf("RefundID=%q; want %q", result.RefundID, "rf_123")
		}
		if result.Status != RefundStatusSuccess {
			t.Errorf("Status=%v; want %v", result.Status, RefundStatusSuccess)
		}
		if result.RefundAmount != 500 {
			t.Errorf("RefundAmount=%d; want %d", result.RefundAmount, 500)
		}
		if !result.SuccessTime.Equal(successTime) {
			t.Errorf("SuccessTime=%v; want %v", result.SuccessTime, successTime)
		}
	})

	t.Run("nil Amount and SuccessTime", func(t *testing.T) {
		refund := &refunddomestic.Refund{
			OutTradeNo:  core.String("order002"),
			OutRefundNo: core.String("refund002"),
			RefundId:    core.String("rf_456"),
			Status:      refunddomestic.STATUS_PROCESSING.Ptr(),
		}

		result := wp.buildRefundNotifyResult(refund)

		if result.RefundAmount != 0 {
			t.Errorf("RefundAmount=%d; want 0", result.RefundAmount)
		}
		if !result.SuccessTime.IsZero() {
			t.Errorf("SuccessTime=%v; want zero", result.SuccessTime)
		}
		if result.Status != RefundStatusProcessing {
			t.Errorf("Status=%v; want %v", result.Status, RefundStatusProcessing)
		}
	})

	t.Run("nil Status defaults to Processing", func(t *testing.T) {
		refund := &refunddomestic.Refund{
			OutTradeNo:  core.String("order003"),
			OutRefundNo: core.String("refund003"),
		}

		result := wp.buildRefundNotifyResult(refund)

		if result.Status != RefundStatusProcessing {
			t.Errorf("Status=%v; want %v", result.Status, RefundStatusProcessing)
		}
	})
}

func TestRefundNotifyHandler_ParseError(t *testing.T) {
	var errorLogged bool
	logger := &testLogger{
		errorFn: func(msg string, kv ...interface{}) {
			if strings.Contains(msg, "failed to parse refund notification") {
				errorLogged = true
			}
		},
	}
	wp := testNewWechatPayWithNotifyHandler(t, WithLogger(logger))

	callbackCalled := false
	handler := wp.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		callbackCalled = true
		return nil
	})

	// Send a request without proper WeChat Pay signature headers — ParseNotifyRequest fails.
	req := httptest.NewRequest(http.MethodPost, "/refund-notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusBadRequest)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type=%q; want %q", ct, "application/json")
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message == "" {
		t.Error("message should not be empty")
	}
	if callbackCalled {
		t.Error("callback should not be called on parse error")
	}
	if !errorLogged {
		t.Error("expected error to be logged for parse failure")
	}
}

func TestRefundNotifyHandler_NilCallback(t *testing.T) {
	wp := &wechatPay{opts: applyOptions(nil)}
	handler := wp.RefundNotifyHandler(nil)

	req := httptest.NewRequest(http.MethodPost, "/refund-notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message != "refund callback is nil" {
		t.Errorf("message=%q; want %q", body.Message, "refund callback is nil")
	}
}

func TestRefundNotifyHandler_ParseErrorInternalReturnsServerError(t *testing.T) {
	wp := &wechatPay{
		notifyHandler: &mockNotifyParser{
			parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
				return nil, errors.New("read request body err: io failure")
			},
		},
		opts: applyOptions(nil),
	}

	handler := wp.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error { return nil })
	req := httptest.NewRequest(http.MethodPost, "/refund-notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
}

// mockNotifyParser is a test mock for the notifyParser interface.
type mockNotifyParser struct {
	parseFn func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error)
}

func (m *mockNotifyParser) ParseNotifyRequest(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
	return m.parseFn(ctx, request, content)
}

func TestPaymentNotifyHandler_Success(t *testing.T) {
	wantTx := payments.Transaction{
		OutTradeNo:    core.String("order_success_001"),
		TransactionId: core.String("txn_success_001"),
		TradeState:    core.String("SUCCESS"),
		Attach:        core.String("test-attach"),
		Amount: &payments.TransactionAmount{
			Total:      core.Int64(2000),
			PayerTotal: core.Int64(1800),
		},
		Payer: &payments.TransactionPayer{
			Openid: core.String("oTestOpenID"),
		},
		SuccessTime: core.String("2026-02-28T15:00:00+08:00"),
	}

	mock := &mockNotifyParser{
		parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
			tx := content.(*payments.Transaction)
			*tx = wantTx
			return &notify.Request{}, nil
		},
	}

	wp := &wechatPay{
		notifyHandler: mock,
		opts:          applyOptions(nil),
	}

	var gotResult *NotifyResult
	handler := wp.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		gotResult = result
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusNoContent)
	}
	if gotResult == nil {
		t.Fatal("callback was not invoked")
	}
	if gotResult.OutTradeNo != "order_success_001" {
		t.Errorf("OutTradeNo=%q; want %q", gotResult.OutTradeNo, "order_success_001")
	}
	if gotResult.TransactionID != "txn_success_001" {
		t.Errorf("TransactionID=%q; want %q", gotResult.TransactionID, "txn_success_001")
	}
	if gotResult.Status != OrderStatusPaid {
		t.Errorf("Status=%v; want %v", gotResult.Status, OrderStatusPaid)
	}
	if gotResult.Amount != 2000 {
		t.Errorf("Amount=%d; want %d", gotResult.Amount, 2000)
	}
	if gotResult.PaidAmount != 1800 {
		t.Errorf("PaidAmount=%d; want %d", gotResult.PaidAmount, 1800)
	}
	if gotResult.PayerOpenID != "oTestOpenID" {
		t.Errorf("PayerOpenID=%q; want %q", gotResult.PayerOpenID, "oTestOpenID")
	}
	if gotResult.Attach != "test-attach" {
		t.Errorf("Attach=%q; want %q", gotResult.Attach, "test-attach")
	}
	wantTime, _ := time.Parse(time.RFC3339, "2026-02-28T15:00:00+08:00")
	if !gotResult.PaidAt.Equal(wantTime) {
		t.Errorf("PaidAt=%v; want %v", gotResult.PaidAt, wantTime)
	}
}

func TestPaymentNotifyHandler_CallbackError(t *testing.T) {
	var errorLogged bool
	logger := &testLogger{
		errorFn: func(msg string, kv ...interface{}) {
			if strings.Contains(msg, "payment notification callback failed") {
				errorLogged = true
			}
		},
	}

	mock := &mockNotifyParser{
		parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
			tx := content.(*payments.Transaction)
			*tx = payments.Transaction{
				OutTradeNo: core.String("order_cb_err"),
				TradeState: core.String("SUCCESS"),
			}
			return &notify.Request{}, nil
		},
	}

	wp := &wechatPay{
		notifyHandler: mock,
		opts:          applyOptions([]Option{WithLogger(logger)}),
	}

	handler := wp.PaymentNotifyHandler(func(ctx context.Context, result *NotifyResult) error {
		return fmt.Errorf("database write failed")
	})

	req := httptest.NewRequest(http.MethodPost, "/notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message != "database write failed" {
		t.Errorf("message=%q; want %q", body.Message, "database write failed")
	}
	if !errorLogged {
		t.Error("expected callback error to be logged")
	}
}

func TestRefundNotifyHandler_Success(t *testing.T) {
	successTime := time.Date(2026, 2, 28, 15, 0, 0, 0, time.FixedZone("CST", 8*3600))
	wantRefund := refunddomestic.Refund{
		OutTradeNo:  core.String("order_refund_001"),
		OutRefundNo: core.String("refund_001"),
		RefundId:    core.String("rf_001"),
		Status:      refunddomestic.STATUS_SUCCESS.Ptr(),
		Amount: &refunddomestic.Amount{
			Refund: core.Int64(500),
		},
		SuccessTime: &successTime,
	}

	mock := &mockNotifyParser{
		parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
			refund := content.(*refunddomestic.Refund)
			*refund = wantRefund
			return &notify.Request{}, nil
		},
	}

	wp := &wechatPay{
		notifyHandler: mock,
		opts:          applyOptions(nil),
	}

	var gotResult *RefundNotifyResult
	handler := wp.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		gotResult = result
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/refund-notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusNoContent)
	}
	if gotResult == nil {
		t.Fatal("callback was not invoked")
	}
	if gotResult.OutTradeNo != "order_refund_001" {
		t.Errorf("OutTradeNo=%q; want %q", gotResult.OutTradeNo, "order_refund_001")
	}
	if gotResult.OutRefundNo != "refund_001" {
		t.Errorf("OutRefundNo=%q; want %q", gotResult.OutRefundNo, "refund_001")
	}
	if gotResult.RefundID != "rf_001" {
		t.Errorf("RefundID=%q; want %q", gotResult.RefundID, "rf_001")
	}
	if gotResult.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", gotResult.Status, RefundStatusSuccess)
	}
	if gotResult.RefundAmount != 500 {
		t.Errorf("RefundAmount=%d; want %d", gotResult.RefundAmount, 500)
	}
	if !gotResult.SuccessTime.Equal(successTime) {
		t.Errorf("SuccessTime=%v; want %v", gotResult.SuccessTime, successTime)
	}
}

func TestRefundNotifyHandler_CallbackError(t *testing.T) {
	var errorLogged bool
	logger := &testLogger{
		errorFn: func(msg string, kv ...interface{}) {
			if strings.Contains(msg, "refund notification callback failed") {
				errorLogged = true
			}
		},
	}

	mock := &mockNotifyParser{
		parseFn: func(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error) {
			refund := content.(*refunddomestic.Refund)
			*refund = refunddomestic.Refund{
				OutTradeNo:  core.String("order_refund_err"),
				OutRefundNo: core.String("refund_err"),
				Status:      refunddomestic.STATUS_SUCCESS.Ptr(),
			}
			return &notify.Request{}, nil
		},
	}

	wp := &wechatPay{
		notifyHandler: mock,
		opts:          applyOptions([]Option{WithLogger(logger)}),
	}

	handler := wp.RefundNotifyHandler(func(ctx context.Context, result *RefundNotifyResult) error {
		return fmt.Errorf("refund processing failed")
	})

	req := httptest.NewRequest(http.MethodPost, "/refund-notify", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("status=%d; want %d", rr.Code, http.StatusInternalServerError)
	}
	var body notifyErrorResponse
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Code != "FAIL" {
		t.Errorf("code=%q; want %q", body.Code, "FAIL")
	}
	if body.Message != "refund processing failed" {
		t.Errorf("message=%q; want %q", body.Message, "refund processing failed")
	}
	if !errorLogged {
		t.Error("expected callback error to be logged")
	}
}
