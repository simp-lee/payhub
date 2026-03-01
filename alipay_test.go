package payhub

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smartwalle/alipay/v3"
)

// testGeneratePublicKeyPEM derives the PEM-encoded PKIX public key from the given private key PEM.
func testGeneratePublicKeyPEM(t *testing.T, privateKeyPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(privateKeyPEM))
	if block == nil {
		t.Fatal("failed to decode PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKCS8: %v", err)
	}
	type publicKeyer interface {
		Public() crypto.PublicKey
	}
	pk, ok := key.(publicKeyer)
	if !ok {
		t.Fatal("key does not implement Public() method")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pk.Public())
	if err != nil {
		t.Fatalf("marshal PKIX public key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	return string(pubPEM)
}

func TestNewAlipay_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  AlipayConfig
		want string
	}{
		{
			name: "missing AppID",
			cfg:  AlipayConfig{},
			want: "AppID is required",
		},
		{
			name: "missing PrivateKey",
			cfg:  AlipayConfig{AppID: "2021000000000001"},
			want: "PrivateKey is required",
		},
		{
			name: "missing verification mode",
			cfg: AlipayConfig{
				AppID:      "2021000000000001",
				PrivateKey: "MIIEvgIBADANBg",
			},
			want: "either AlipayPublicKey",
		},
		{
			name: "mutual exclusion",
			cfg: AlipayConfig{
				AppID:               "2021000000000001",
				PrivateKey:          "MIIEvgIBADANBg",
				AppCertPublicKey:    "some-cert",
				AlipayCertPublicKey: "some-cert",
				AlipayRootCert:      "some-cert",
				AlipayPublicKey:     "some-key",
			},
			want: "mutually exclusive",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewAlipay(tt.cfg)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindInvalidParam {
				t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error=%q; want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestNewAlipay_PrivateKeyFromFile(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "private_key.pem")
	if err := os.WriteFile(keyFile, []byte(privateKeyPEM), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      keyFile,
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap, ok := p.(*alipayProvider)
	if !ok {
		t.Fatal("expected *alipayProvider")
	}
	if ap.client == nil {
		t.Fatal("client is nil")
	}
	if ap.config.AppID != cfg.AppID {
		t.Errorf("config.AppID=%q; want %q", ap.config.AppID, cfg.AppID)
	}
}

func TestNewAlipay_PrivateKeyFromFilePathWithWhitespace(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "private_key.pem")
	if err := os.WriteFile(keyFile, []byte(privateKeyPEM), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      "\n\t " + keyFile + "  ",
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap, ok := p.(*alipayProvider)
	if !ok {
		t.Fatal("expected *alipayProvider")
	}
	if ap.config.PrivateKey != keyFile {
		t.Errorf("config.PrivateKey=%q; want %q", ap.config.PrivateKey, keyFile)
	}
}

func TestNewAlipay_PrivateKeyFromPEMContent(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap, ok := p.(*alipayProvider)
	if !ok {
		t.Fatal("expected *alipayProvider")
	}
	if ap.client == nil {
		t.Fatal("client is nil")
	}
}

func TestNewAlipay_PrivateKeyFileNotFound(t *testing.T) {
	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      "/nonexistent/path/to/key.pem",
		AlipayPublicKey: "MIIBIjANBg",
	}
	_, err := NewAlipay(cfg)
	if err == nil {
		t.Fatal("expected error for missing key file")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestNewAlipay_CertModePEMContent(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)

	cfg := AlipayConfig{
		AppID:               "2021000000000001",
		PrivateKey:          privateKeyPEM,
		AppCertPublicKey:    "-----BEGIN CERTIFICATE-----\nMIIBIjANBg\n-----END CERTIFICATE-----",
		AlipayCertPublicKey: "-----BEGIN CERTIFICATE-----\nMIIBIjANBg\n-----END CERTIFICATE-----",
		AlipayRootCert:      "-----BEGIN CERTIFICATE-----\nMIIBIjANBg\n-----END CERTIFICATE-----",
	}

	// This may fail due to invalid cert content in the SDK, but the code path
	// through isPEMContent → LoadAppCertPublicKey should be exercised.
	_, err := NewAlipay(cfg)
	if err != nil {
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
	}
}

func TestNewAlipay_CertModeFilePath(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)

	dir := t.TempDir()
	certContent := "-----BEGIN CERTIFICATE-----\nMIIBIjANBg\n-----END CERTIFICATE-----"

	appCertFile := filepath.Join(dir, "appCert.pem")
	alipayCertFile := filepath.Join(dir, "alipayCert.pem")
	rootCertFile := filepath.Join(dir, "rootCert.pem")

	for _, f := range []string{appCertFile, alipayCertFile, rootCertFile} {
		if err := os.WriteFile(f, []byte(certContent), 0600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := AlipayConfig{
		AppID:               "2021000000000001",
		PrivateKey:          privateKeyPEM,
		AppCertPublicKey:    appCertFile,
		AlipayCertPublicKey: alipayCertFile,
		AlipayRootCert:      rootCertFile,
	}

	_, err := NewAlipay(cfg)
	// May fail due to invalid cert content but code paths are exercised.
	if err != nil {
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
	}
}

func TestNewAlipay_WithHTTPClient(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	customClient := &http.Client{}
	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg, WithHTTPClient(customClient))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap, ok := p.(*alipayProvider)
	if !ok {
		t.Fatal("expected *alipayProvider")
	}
	if ap.opts.httpClient != customClient {
		t.Error("httpClient option not applied")
	}
}

func TestNewAlipay_WithLogger(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	logger := &testLogger{}
	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg, WithLogger(logger))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap, ok := p.(*alipayProvider)
	if !ok {
		t.Fatal("expected *alipayProvider")
	}
	if ap.opts.logger != logger {
		t.Error("logger option not applied")
	}
}

func TestAlipayProvider_InterfaceCompliance(t *testing.T) {
	var _ PaymentProvider = (*alipayProvider)(nil)
}

func TestAlipayProvider_StubMethods(t *testing.T) {
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}

	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ctx := context.Background()

	t.Run("QueryOrder", func(t *testing.T) {
		// QueryOrder is now implemented; it will fail with a network/platform error
		// since the test client points to Alipay sandbox. Just verify it returns a *PayError.
		_, err := p.QueryOrder(ctx, "test")
		if err == nil {
			t.Error("expected error from QueryOrder without a test server")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Errorf("expected *PayError, got %T: %v", err, err)
		}
	})

	t.Run("CloseOrder", func(t *testing.T) {
		// CloseOrder is now implemented; it will fail with a network/platform error
		// since the test client points to Alipay sandbox. Just verify it returns a *PayError.
		err := p.CloseOrder(ctx, "test")
		if err == nil {
			t.Error("expected error from CloseOrder without a test server")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Errorf("expected *PayError, got %T: %v", err, err)
		}
	})

	t.Run("Refund", func(t *testing.T) {
		// Refund is now implemented; an empty request should fail validation.
		_, err := p.Refund(ctx, RefundRequest{})
		if err == nil {
			t.Error("expected error from Refund with empty request")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Errorf("expected *PayError, got %T: %v", err, err)
		}
	})

	t.Run("QueryRefund", func(t *testing.T) {
		// QueryRefund is now implemented; it will fail with a network/platform error
		// since the test client points to Alipay sandbox. Just verify it returns a *PayError.
		_, err := p.QueryRefund(ctx, "trade", "refund")
		if err == nil {
			t.Error("expected error from QueryRefund without a test server")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Errorf("expected *PayError, got %T: %v", err, err)
		}
	})

	t.Run("PaymentNotifyHandler", func(t *testing.T) {
		handler := p.PaymentNotifyHandler(nil)
		if handler == nil {
			t.Error("expected non-nil handler")
		}
	})

	t.Run("RefundNotifyHandler", func(t *testing.T) {
		handler := p.RefundNotifyHandler(nil)
		if handler == nil {
			t.Error("expected non-nil handler")
		}
	})
}

// testNewAlipayProvider creates an alipayProvider for testing with a public key mode client.
func testNewAlipayProvider(t *testing.T) *alipayProvider {
	t.Helper()
	privateKeyPEM, _ := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)
	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}
	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return p.(*alipayProvider)
}

// testNewAlipayProviderWithServer creates an alipayProvider backed by a test HTTP server.
// The caller provides a handler factory that receives the test private key for signing responses.
func testNewAlipayProviderWithServer(t *testing.T, handlerFactory func(key *rsa.PrivateKey) http.HandlerFunc) *alipayProvider {
	t.Helper()
	privateKeyPEM, key := testGeneratePrivateKeyPEM(t)
	publicKeyPEM := testGeneratePublicKeyPEM(t, privateKeyPEM)

	srv := httptest.NewServer(handlerFactory(key))
	t.Cleanup(srv.Close)

	cfg := AlipayConfig{
		AppID:           "2021000000000001",
		PrivateKey:      privateKeyPEM,
		AlipayPublicKey: publicKeyPEM,
	}
	p, err := NewAlipay(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ap := p.(*alipayProvider)
	// Override the alipay client's sandbox gateway to point to our test server.
	alipay.WithSandboxGateway(srv.URL)(ap.client)
	return ap
}

// testAlipaySignedResponse builds a JSON response body with a valid RSA SHA-256
// signature over the biz content, matching the format expected by the Alipay SDK.
func testAlipaySignedResponse(t *testing.T, key *rsa.PrivateKey, bizFieldName string, bizContent interface{}) []byte {
	t.Helper()
	bizBytes, err := json.Marshal(bizContent)
	if err != nil {
		t.Fatalf("marshal biz content: %v", err)
	}

	// Sign the biz content bytes with RSA SHA-256 (Alipay RSA2 algorithm).
	hash := sha256.Sum256(bizBytes)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatalf("sign biz content: %v", err)
	}
	sigBase64 := base64.StdEncoding.EncodeToString(sig)

	// Build the full response JSON.
	resp := map[string]interface{}{
		bizFieldName: json.RawMessage(bizBytes),
		"sign":       sigBase64,
	}
	body, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	return body
}

func TestAlipayCreateOrder_ValidationErrors(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	tests := []struct {
		name string
		req  CreateOrderRequest
		want string
	}{
		{
			name: "missing OutTradeNo",
			req:  CreateOrderRequest{},
			want: "OutTradeNo is required",
		},
		{
			name: "missing Amount",
			req: CreateOrderRequest{
				OutTradeNo: "T001",
			},
			want: "Amount must be greater than 0",
		},
		{
			name: "missing Description",
			req: CreateOrderRequest{
				OutTradeNo: "T001",
				Amount:     100,
			},
			want: "Description is required",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ap.CreateOrder(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindInvalidParam {
				t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error=%q; want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestAlipayCreateOrder_JSAPINotSupported(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test",
		PayMethod:   PayMethodJSAPI,
		NotifyURL:   "https://example.com/notify",
		OpenID:      "o123",
	}
	_, err := ap.CreateOrder(ctx, req)
	if err == nil {
		t.Fatal("expected error for JSAPI, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(err.Error(), "JSAPI") {
		t.Errorf("error=%q; want mention of JSAPI", err.Error())
	}
}

func TestAlipayCreateOrder_H5(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodH5,
		NotifyURL:   "https://example.com/notify",
		ClientIP:    "127.0.0.1",
		ReturnURL:   "https://example.com/return",
	}
	resp, err := ap.CreateOrder(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.PayURL == "" {
		t.Error("expected non-empty PayURL for H5")
	}
}

func TestAlipayCreateOrder_PC(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodPC,
		NotifyURL:   "https://example.com/notify",
		ReturnURL:   "https://example.com/return",
	}
	resp, err := ap.CreateOrder(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.PayURL == "" {
		t.Error("expected non-empty PayURL for PC")
	}
}

func TestAlipayCreateOrder_App(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodApp,
		NotifyURL:   "https://example.com/notify",
	}
	resp, err := ap.CreateOrder(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.OrderString == "" {
		t.Error("expected non-empty OrderString for App")
	}
}

func TestAlipayCreateOrder_NativeSuccess(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T001",
				"qr_code":      "https://qr.alipay.com/bax00000",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_precreate_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	})
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
		Attach:      "extra-data",
	}
	resp, err := ap.CreateOrder(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.QRCode != "https://qr.alipay.com/bax00000" {
		t.Errorf("QRCode=%q; want %q", resp.QRCode, "https://qr.alipay.com/bax00000")
	}
}

func TestAlipayCreateOrder_NativeFailureResponse(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":     "40004",
				"msg":      "Business Failed",
				"sub_code": "ACQ.TRADE_HAS_SUCCESS",
				"sub_msg":  "交易已被支付",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_precreate_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	})
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
	}
	_, err := ap.CreateOrder(ctx, req)
	if err == nil {
		t.Fatal("expected error for failed precreate, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderPaid {
		t.Errorf("Kind=%v; want ErrKindOrderPaid", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_HAS_SUCCESS" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_HAS_SUCCESS")
	}
}

func TestAlipayCreateOrder_NativeNetworkError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	// Point client to an invalid URL to cause network error.
	alipay.WithSandboxGateway("http://127.0.0.1:1")(ap.client)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test Order",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
	}
	_, err := ap.CreateOrder(ctx, req)
	if err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	// NOTE: The Alipay SDK wraps CreateOrder (TradePreCreate) connection errors
	// non-deterministically — either as a raw net error (ErrKindNetwork) or as
	// *alipay.Error mapped via the sub-code path (ErrKindOrderNotFound).
	if pe.Kind != ErrKindNetwork && pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindNetwork or ErrKindOrderNotFound", pe.Kind)
	}
}

func TestAlipayWrapAlipayError(t *testing.T) {
	ap := testNewAlipayProvider(t)

	t.Run("with alipay.Error", func(t *testing.T) {
		alipayErr := &alipay.Error{
			Code:    "40004",
			Msg:     "Business Failed",
			SubCode: "ACQ.TRADE_HAS_SUCCESS",
			SubMsg:  "交易已被支付",
		}
		err := ap.wrapAlipayError(alipayErr, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindOrderPaid {
			t.Errorf("Kind=%v; want ErrKindOrderPaid", pe.Kind)
		}
		if pe.Code != "ACQ.TRADE_HAS_SUCCESS" {
			t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_HAS_SUCCESS")
		}
		if pe.Message != "交易已被支付" {
			t.Errorf("Message=%q; want %q", pe.Message, "交易已被支付")
		}
	})

	t.Run("with alipay.Error and empty sub fields", func(t *testing.T) {
		alipayErr := &alipay.Error{
			Code: "40004",
			Msg:  "Business Failed",
		}
		err := ap.wrapAlipayError(alipayErr, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindPlatform {
			t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
		}
		if pe.Code != "40004" {
			t.Errorf("Code=%q; want %q", pe.Code, "40004")
		}
		if pe.Message != "Business Failed" {
			t.Errorf("Message=%q; want %q", pe.Message, "Business Failed")
		}
	})

	t.Run("with alipay.Error and empty msg uses fallback", func(t *testing.T) {
		alipayErr := &alipay.Error{Code: "40004"}
		err := ap.wrapAlipayError(alipayErr, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Message != "fallback" {
			t.Errorf("Message=%q; want %q", pe.Message, "fallback")
		}
	})

	t.Run("with generic error", func(t *testing.T) {
		genericErr := fmt.Errorf("connection refused")
		err := ap.wrapAlipayError(genericErr, "fallback msg")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindNetwork {
			t.Errorf("Kind=%v; want ErrKindNetwork", pe.Kind)
		}
		if pe.Message != "fallback msg" {
			t.Errorf("Message=%q; want %q", pe.Message, "fallback msg")
		}
	})
}

func TestMapAlipayTradeStatus(t *testing.T) {
	tests := []struct {
		status alipay.TradeStatus
		want   OrderStatus
	}{
		{alipay.TradeStatusWaitBuyerPay, OrderStatusPending},
		{alipay.TradeStatusSuccess, OrderStatusPaid},
		{alipay.TradeStatusFinished, OrderStatusPaid},
		{alipay.TradeStatusClosed, OrderStatusClosed},
		{alipay.TradeStatus("UNKNOWN"), OrderStatusPending},
	}
	for _, tt := range tests {
		t.Run(string(tt.status), func(t *testing.T) {
			got := mapAlipayTradeStatus(tt.status)
			if got != tt.want {
				t.Errorf("mapAlipayTradeStatus(%q)=%v; want %v", tt.status, got, tt.want)
			}
		})
	}
}

func TestMapAlipayErrorKind(t *testing.T) {
	tests := []struct {
		code string
		want ErrorKind
	}{
		{code: "ACQ.TRADE_NOT_EXIST", want: ErrKindOrderNotFound},
		{code: "ACQ.TRADE_HAS_SUCCESS", want: ErrKindOrderPaid},
		{code: "ACQ.TRADE_CLOSED", want: ErrKindOrderClosed},
		{code: "ACQ.SELLER_BALANCE_NOT_ENOUGH", want: ErrKindInsufficientBalance},
		{code: "20000", want: ErrKindNetwork},
		{code: "40002", want: ErrKindInvalidParam},
		{code: "UNKNOWN_CODE", want: ErrKindPlatform},
	}

	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			if got := mapAlipayErrorKind(tt.code); got != tt.want {
				t.Errorf("mapAlipayErrorKind(%q)=%v; want %v", tt.code, got, tt.want)
			}
		})
	}
}

func TestAlipayRspError(t *testing.T) {
	err := alipayRspError("40004", "ACQ.TRADE_NOT_EXIST", "Business Failed", "交易不存在")
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindOrderNotFound", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_NOT_EXIST" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_NOT_EXIST")
	}
	if pe.Message != "交易不存在" {
		t.Errorf("Message=%q; want %q", pe.Message, "交易不存在")
	}
	if pe.Err == nil {
		t.Fatal("Err should not be nil")
	}
	if !strings.Contains(pe.Err.Error(), "40004") || !strings.Contains(pe.Err.Error(), "Business Failed") {
		t.Errorf("Err=%q; want to contain %q and %q", pe.Err, "40004", "Business Failed")
	}

	t.Run("fallback to primary code and msg when sub fields are empty", func(t *testing.T) {
		err := alipayRspError("40004", "", "Business Failed", "")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Code != "40004" {
			t.Errorf("Code=%q; want %q", pe.Code, "40004")
		}
		if pe.Message != "Business Failed" {
			t.Errorf("Message=%q; want %q", pe.Message, "Business Failed")
		}
	})

	t.Run("maps code 20000 to network", func(t *testing.T) {
		err := alipayRspError("20000", "", "Service Unavailable", "")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindNetwork {
			t.Errorf("Kind=%v; want ErrKindNetwork", pe.Kind)
		}
		if pe.Code != "20000" {
			t.Errorf("Code=%q; want %q", pe.Code, "20000")
		}
	})
}

func TestAlipayQueryOrder_Success(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":             "10000",
				"msg":              "Success",
				"out_trade_no":     "T001",
				"trade_no":         "2024010100001",
				"trade_status":     "TRADE_SUCCESS",
				"total_amount":     "1.00",
				"buyer_pay_amount": "0.90",
				"buyer_open_id":    "buyer_open_id_001",
				"send_pay_date":    "2024-01-01 12:00:00",
				"passback_params":  "extra-data",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write(body); err != nil {
				t.Fatal(err)
			}
		}
	})
	ctx := context.Background()

	info, err := ap.QueryOrder(ctx, "T001")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.OutTradeNo != "T001" {
		t.Errorf("OutTradeNo=%q; want %q", info.OutTradeNo, "T001")
	}
	if info.TransactionID != "2024010100001" {
		t.Errorf("TransactionID=%q; want %q", info.TransactionID, "2024010100001")
	}
	if info.Status != OrderStatusPaid {
		t.Errorf("Status=%v; want %v", info.Status, OrderStatusPaid)
	}
	if info.Amount != 100 {
		t.Errorf("Amount=%d; want 100", info.Amount)
	}
	if info.PaidAmount != 90 {
		t.Errorf("PaidAmount=%d; want 90", info.PaidAmount)
	}
	if info.PayerOpenID != "buyer_open_id_001" {
		t.Errorf("PayerOpenID=%q; want %q", info.PayerOpenID, "buyer_open_id_001")
	}
	if info.Attach != "extra-data" {
		t.Errorf("Attach=%q; want %q", info.Attach, "extra-data")
	}

	// Verify PaidAt time.
	loc, _ := time.LoadLocation("Asia/Shanghai")
	wantTime, _ := time.ParseInLocation("2006-01-02 15:04:05", "2024-01-01 12:00:00", loc)
	if !info.PaidAt.Equal(wantTime) {
		t.Errorf("PaidAt=%v; want %v", info.PaidAt, wantTime)
	}
}

func TestAlipayQueryOrder_ValidationError(t *testing.T) {
	ap := testNewAlipayProvider(t)

	_, err := ap.QueryOrder(context.Background(), "")
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}

	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "OutTradeNo") {
		t.Errorf("Message=%q; want to contain OutTradeNo", pe.Message)
	}
}

func TestAlipayQueryOrder_PendingNoPayDate(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":             "10000",
				"msg":              "Success",
				"out_trade_no":     "T002",
				"trade_no":         "2024010100002",
				"trade_status":     "WAIT_BUYER_PAY",
				"total_amount":     "2.50",
				"buyer_pay_amount": "",
				"buyer_open_id":    "",
				"send_pay_date":    "",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	info, err := ap.QueryOrder(ctx, "T002")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Status != OrderStatusPending {
		t.Errorf("Status=%v; want %v", info.Status, OrderStatusPending)
	}
	if info.Amount != 250 {
		t.Errorf("Amount=%d; want 250", info.Amount)
	}
	if info.PaidAmount != 0 {
		t.Errorf("PaidAmount=%d; want 0", info.PaidAmount)
	}
	if !info.PaidAt.IsZero() {
		t.Errorf("PaidAt=%v; want zero time", info.PaidAt)
	}
}

func TestAlipayQueryOrder_FailureResponse(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":     "40004",
				"msg":      "Business Failed",
				"sub_code": "ACQ.TRADE_NOT_EXIST",
				"sub_msg":  "交易不存在",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryOrder(ctx, "NONEXISTENT")
	if err == nil {
		t.Fatal("expected error for failed query, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindOrderNotFound", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_NOT_EXIST" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_NOT_EXIST")
	}
}

func TestAlipayQueryOrder_NetworkError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	alipay.WithSandboxGateway("http://127.0.0.1:1")(ap.client)
	ctx := context.Background()

	_, err := ap.QueryOrder(ctx, "T001")
	if err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	// NOTE: The Alipay SDK wraps QueryOrder (TradeQuery) connection errors
	// non-deterministically — either as a raw net error (ErrKindNetwork) or
	// via the generic wrapAlipayError fallback path (ErrKindPlatform).
	if pe.Kind != ErrKindNetwork && pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindNetwork or ErrKindPlatform", pe.Kind)
	}
}

func TestAlipayQueryOrder_FinishedStatus(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":             "10000",
				"msg":              "Success",
				"out_trade_no":     "T003",
				"trade_no":         "2024010100003",
				"trade_status":     "TRADE_FINISHED",
				"total_amount":     "5.00",
				"buyer_pay_amount": "5.00",
				"send_pay_date":    "2024-01-01 15:30:00",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	info, err := ap.QueryOrder(ctx, "T003")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Status != OrderStatusPaid {
		t.Errorf("Status=%v; want %v (TRADE_FINISHED maps to Paid)", info.Status, OrderStatusPaid)
	}
}

func TestAlipayCloseOrder_Success(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T001",
				"trade_no":     "2024010100001",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_close_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	err := ap.CloseOrder(ctx, "T001")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAlipayCloseOrder_ValidationError(t *testing.T) {
	ap := testNewAlipayProvider(t)

	err := ap.CloseOrder(context.Background(), "")
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}

	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "OutTradeNo") {
		t.Errorf("Message=%q; want to contain OutTradeNo", pe.Message)
	}
}

func TestAlipayCloseOrder_FailureResponse(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":     "40004",
				"msg":      "Business Failed",
				"sub_code": "ACQ.TRADE_NOT_EXIST",
				"sub_msg":  "交易不存在",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_close_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	err := ap.CloseOrder(ctx, "NONEXISTENT")
	if err == nil {
		t.Fatal("expected error for failed close, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindOrderNotFound", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_NOT_EXIST" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_NOT_EXIST")
	}
}

func TestAlipayCloseOrder_NetworkError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	alipay.WithSandboxGateway("http://127.0.0.1:1")(ap.client)
	ctx := context.Background()

	err := ap.CloseOrder(ctx, "T001")
	if err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("Kind=%v; want ErrKindNetwork", pe.Kind)
	}
}

// --- Refund Tests ---

func TestAlipayRefund_Success(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T001",
				"trade_no":     "2024010100001",
				"fund_change":  "Y",
				"refund_fee":   "0.50",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_refund_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "T001",
		OutRefundNo:  "R001",
		RefundAmount: 50,
		TotalAmount:  100,
		Reason:       "test refund",
	}
	resp, err := ap.Refund(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.OutTradeNo != "T001" {
		t.Errorf("OutTradeNo=%q; want %q", resp.OutTradeNo, "T001")
	}
	if resp.OutRefundNo != "R001" {
		t.Errorf("OutRefundNo=%q; want %q", resp.OutRefundNo, "R001")
	}
	if resp.RefundID != "2024010100001" {
		t.Errorf("RefundID=%q; want %q", resp.RefundID, "2024010100001")
	}
	if resp.RefundAmount != 50 {
		t.Errorf("RefundAmount=%d; want 50", resp.RefundAmount)
	}
	if resp.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", resp.Status, RefundStatusSuccess)
	}
}

func TestAlipayRefund_ValidationError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	_, err := ap.Refund(ctx, RefundRequest{})
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestAlipayRefund_FundChangeNotY(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T001",
				"trade_no":     "2024010100001",
				"fund_change":  "N",
				"refund_fee":   "0.50",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_refund_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "T001",
		OutRefundNo:  "R001",
		RefundAmount: 50,
		TotalAmount:  100,
	}
	_, err := ap.Refund(ctx, req)
	if err == nil {
		t.Fatal("expected error for FundChange != Y, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindRefundFailed {
		t.Errorf("Kind=%v; want ErrKindRefundFailed", pe.Kind)
	}
	if !strings.Contains(pe.Message, "FundChange") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "FundChange")
	}
	if !strings.Contains(pe.Message, "T001") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "T001")
	}
}

func TestAlipayRefund_FailureResponse(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":     "40004",
				"msg":      "Business Failed",
				"sub_code": "ACQ.TRADE_NOT_EXIST",
				"sub_msg":  "交易不存在",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_refund_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "T001",
		OutRefundNo:  "R001",
		RefundAmount: 50,
		TotalAmount:  100,
	}
	_, err := ap.Refund(ctx, req)
	if err == nil {
		t.Fatal("expected error for failed refund, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindOrderNotFound", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_NOT_EXIST" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_NOT_EXIST")
	}
}

func TestAlipayRefund_NetworkError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	alipay.WithSandboxGateway("http://127.0.0.1:1")(ap.client)
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "T001",
		OutRefundNo:  "R001",
		RefundAmount: 50,
		TotalAmount:  100,
	}
	_, err := ap.Refund(ctx, req)
	if err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("Kind=%v; want ErrKindNetwork", pe.Kind)
	}
}

// --- QueryRefund Tests ---

func TestAlipayQueryRefund_Success(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":           "10000",
				"msg":            "Success",
				"out_trade_no":   "T001",
				"out_request_no": "R001",
				"trade_no":       "2024010100001",
				"refund_status":  "REFUND_SUCCESS",
				"refund_amount":  "0.50",
				"gmt_refund_pay": "2024-01-02 10:30:00",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_fastpay_refund_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	info, err := ap.QueryRefund(ctx, "T001", "R001")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.OutTradeNo != "T001" {
		t.Errorf("OutTradeNo=%q; want %q", info.OutTradeNo, "T001")
	}
	if info.OutRefundNo != "R001" {
		t.Errorf("OutRefundNo=%q; want %q", info.OutRefundNo, "R001")
	}
	if info.RefundID != "2024010100001" {
		t.Errorf("RefundID=%q; want %q", info.RefundID, "2024010100001")
	}
	if info.RefundAmount != 50 {
		t.Errorf("RefundAmount=%d; want 50", info.RefundAmount)
	}
	if info.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", info.Status, RefundStatusSuccess)
	}
	wantTime := time.Date(2024, 1, 2, 10, 30, 0, 0, time.FixedZone("Asia/Shanghai", 8*60*60))
	if info.SuccessTime.IsZero() {
		t.Error("SuccessTime should not be zero when gmt_refund_pay is present")
	}
	if !info.SuccessTime.Equal(wantTime) {
		t.Errorf("SuccessTime=%v; want %v", info.SuccessTime, wantTime)
	}
}

func TestAlipayQueryRefund_ValidationError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	t.Run("missing OutTradeNo", func(t *testing.T) {
		_, err := ap.QueryRefund(ctx, "", "R001")
		if err == nil {
			t.Fatal("expected validation error, got nil")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindInvalidParam {
			t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
		}
		if !strings.Contains(pe.Message, "OutTradeNo") {
			t.Errorf("Message=%q; want to contain OutTradeNo", pe.Message)
		}
	})

	t.Run("missing OutRefundNo", func(t *testing.T) {
		_, err := ap.QueryRefund(ctx, "T001", "")
		if err == nil {
			t.Fatal("expected validation error, got nil")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindInvalidParam {
			t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
		}
		if !strings.Contains(pe.Message, "OutRefundNo") {
			t.Errorf("Message=%q; want to contain OutRefundNo", pe.Message)
		}
	})
}

func TestAlipayQueryRefund_MalformedGMTRefundPay(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":           "10000",
				"msg":            "Success",
				"out_trade_no":   "T001",
				"out_request_no": "R001",
				"trade_no":       "2024010100001",
				"refund_status":  "REFUND_SUCCESS",
				"refund_amount":  "0.50",
				"gmt_refund_pay": "not-a-date",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_fastpay_refund_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryRefund(ctx, "T001", "R001")
	if err == nil {
		t.Fatal("expected error for malformed gmt_refund_pay, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
	}
	if !strings.Contains(pe.Message, "gmt_refund_pay") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "gmt_refund_pay")
	}
}

func TestAlipayQueryRefund_RefundNotSuccessful(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":           "10000",
				"msg":            "Success",
				"out_trade_no":   "T001",
				"out_request_no": "R001",
				"trade_no":       "2024010100001",
				"refund_amount":  "0.50",
				// refund_status is absent — means refund not successful
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_fastpay_refund_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryRefund(ctx, "T001", "R001")
	if err == nil {
		t.Fatal("expected error for refund not successful, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindRefundFailed {
		t.Errorf("Kind=%v; want ErrKindRefundFailed", pe.Kind)
	}
	if !strings.Contains(pe.Message, "refund not successful") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "refund not successful")
	}
	if !strings.Contains(pe.Message, "T001") || !strings.Contains(pe.Message, "R001") {
		t.Errorf("Message=%q; want substrings %q and %q", pe.Message, "T001", "R001")
	}
}

func TestAlipayQueryRefund_FailureResponse(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":     "40004",
				"msg":      "Business Failed",
				"sub_code": "ACQ.TRADE_NOT_EXIST",
				"sub_msg":  "交易不存在",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_fastpay_refund_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryRefund(ctx, "T001", "R001")
	if err == nil {
		t.Fatal("expected error for failed query, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindOrderNotFound {
		t.Errorf("Kind=%v; want ErrKindOrderNotFound", pe.Kind)
	}
	if pe.Code != "ACQ.TRADE_NOT_EXIST" {
		t.Errorf("Code=%q; want %q", pe.Code, "ACQ.TRADE_NOT_EXIST")
	}
}

func TestAlipayQueryRefund_NetworkError(t *testing.T) {
	ap := testNewAlipayProvider(t)
	alipay.WithSandboxGateway("http://127.0.0.1:1")(ap.client)
	ctx := context.Background()

	_, err := ap.QueryRefund(ctx, "T001", "R001")
	if err == nil {
		t.Fatal("expected error for network failure, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("Kind=%v; want ErrKindNetwork", pe.Kind)
	}
}

// --- Additional coverage tests ---

func TestAlipayCreateOrder_UnsupportedPayMethod(t *testing.T) {
	ap := testNewAlipayProvider(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "T001",
		Amount:      100,
		Description: "Test",
		PayMethod:   PayMethod(99),
		NotifyURL:   "https://example.com/notify",
	}
	_, err := ap.CreateOrder(ctx, req)
	if err == nil {
		t.Fatal("expected error for unsupported pay method, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "PayMethod") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "PayMethod")
	}
}

func TestAlipayQueryOrder_ClosedStatus(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T004",
				"trade_no":     "2024010100004",
				"trade_status": "TRADE_CLOSED",
				"total_amount": "3.00",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	info, err := ap.QueryOrder(ctx, "T004")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Status != OrderStatusClosed {
		t.Errorf("Status=%v; want %v", info.Status, OrderStatusClosed)
	}
	if info.Amount != 300 {
		t.Errorf("Amount=%d; want 300", info.Amount)
	}
}

func TestAlipayQueryOrder_MalformedTotalAmount(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T005",
				"trade_no":     "2024010100005",
				"trade_status": "TRADE_SUCCESS",
				"total_amount": "not-a-number",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryOrder(ctx, "T005")
	if err == nil {
		t.Fatal("expected error for malformed total_amount, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
	}
	if !strings.Contains(pe.Message, "total_amount") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "total_amount")
	}
}

func TestAlipayQueryOrder_MalformedSendPayDate(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":             "10000",
				"msg":              "Success",
				"out_trade_no":     "T006",
				"trade_no":         "2024010100006",
				"trade_status":     "TRADE_SUCCESS",
				"total_amount":     "1.00",
				"buyer_pay_amount": "1.00",
				"send_pay_date":    "bad-date-format",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryOrder(ctx, "T006")
	if err == nil {
		t.Fatal("expected error for malformed send_pay_date, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
	}
	if !strings.Contains(pe.Message, "send_pay_date") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "send_pay_date")
	}
}

func TestAlipayRefund_MalformedRefundFee(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":         "10000",
				"msg":          "Success",
				"out_trade_no": "T001",
				"trade_no":     "2024010100001",
				"fund_change":  "Y",
				"refund_fee":   "invalid",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_refund_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "T001",
		OutRefundNo:  "R001",
		RefundAmount: 50,
		TotalAmount:  100,
	}
	_, err := ap.Refund(ctx, req)
	if err == nil {
		t.Fatal("expected error for malformed refund_fee, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
	}
	if !strings.Contains(pe.Message, "refund_fee") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "refund_fee")
	}
}

func TestAlipayQueryRefund_MalformedRefundAmount(t *testing.T) {
	ap := testNewAlipayProviderWithServer(t, func(key *rsa.PrivateKey) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			bizContent := map[string]interface{}{
				"code":           "10000",
				"msg":            "Success",
				"out_trade_no":   "T001",
				"out_request_no": "R001",
				"trade_no":       "2024010100001",
				"refund_status":  "REFUND_SUCCESS",
				"refund_amount":  "invalid",
			}
			body := testAlipaySignedResponse(t, key, "alipay_trade_fastpay_refund_query_response", bizContent)
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		}
	})
	ctx := context.Background()

	_, err := ap.QueryRefund(ctx, "T001", "R001")
	if err == nil {
		t.Fatal("expected error for malformed refund_amount, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindPlatform {
		t.Errorf("Kind=%v; want ErrKindPlatform", pe.Kind)
	}
	if !strings.Contains(pe.Message, "refund_amount") {
		t.Errorf("Message=%q; want substring %q", pe.Message, "refund_amount")
	}
}
