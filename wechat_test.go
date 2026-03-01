package payhub

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wechatpay-apiv3/wechatpay-go/core"
	"github.com/wechatpay-apiv3/wechatpay-go/core/option"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/app"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/h5"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/jsapi"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/native"
	"github.com/wechatpay-apiv3/wechatpay-go/services/refunddomestic"
	"github.com/wechatpay-apiv3/wechatpay-go/utils"
)

// testGeneratePrivateKeyPEM generates a fresh PKCS8 PEM-encoded RSA private key for testing.
func testGeneratePrivateKeyPEM(t *testing.T) (pemStr string, key *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	pemStr = string(pem.EncodeToMemory(block))
	return pemStr, key
}

// testGenerateCertPEM generates a self-signed certificate PEM for testing using the given key.
func testGenerateCertPEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	return string(pem.EncodeToMemory(block))
}

// testWriteFile writes content to a temp file and returns the path.
func testWriteFile(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	return path
}

func TestNewWechatPay_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  WechatPayConfig
		want string
	}{
		{
			name: "missing AppID",
			cfg:  WechatPayConfig{},
			want: "AppID is required",
		},
		{
			name: "missing MchID",
			cfg:  WechatPayConfig{AppID: "wx123"},
			want: "MchID is required",
		},
		{
			name: "missing MchCertSerialNo",
			cfg:  WechatPayConfig{AppID: "wx123", MchID: "1234567890"},
			want: "MchCertSerialNo is required",
		},
		{
			name: "missing MchAPIv3Key",
			cfg:  WechatPayConfig{AppID: "wx123", MchID: "1234567890", MchCertSerialNo: "SERIAL123"},
			want: "MchAPIv3Key is required",
		},
		{
			name: "missing PrivateKey",
			cfg:  WechatPayConfig{AppID: "wx123", MchID: "1234567890", MchCertSerialNo: "SERIAL123", MchAPIv3Key: "v3key123456789012345678901234"},
			want: "PrivateKey is required",
		},
		{
			name: "PKCS1 format rejected",
			cfg: WechatPayConfig{
				AppID:           "wx123",
				MchID:           "1234567890",
				MchCertSerialNo: "SERIAL123",
				MchAPIv3Key:     "v3key123456789012345678901234",
				PrivateKey:      "-----BEGIN RSA PRIVATE KEY-----\nfake",
			},
			want: "PKCS1 format",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewWechatPay(tt.cfg)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindInvalidParam {
				t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
			}
			if got := err.Error(); !strings.Contains(got, tt.want) {
				t.Errorf("error=%q; want substring %q", got, tt.want)
			}
		})
	}
}

func TestNewWechatPay_InvalidPrivateKeyPEM(t *testing.T) {
	cfg := WechatPayConfig{
		AppID:           "wx123",
		MchID:           "1234567890",
		MchCertSerialNo: "SERIAL123",
		MchAPIv3Key:     "v3key123456789012345678901234",
		PrivateKey:      "-----BEGIN PRIVATE KEY-----\ninvalid-base64\n-----END PRIVATE KEY-----",
	}
	_, err := NewWechatPay(cfg)
	if err == nil {
		t.Fatal("expected error for invalid PEM key content")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestNewWechatPay_InvalidPrivateKeyFilePath(t *testing.T) {
	cfg := WechatPayConfig{
		AppID:           "wx123",
		MchID:           "1234567890",
		MchCertSerialNo: "SERIAL123",
		MchAPIv3Key:     "v3key123456789012345678901234",
		PrivateKey:      "/nonexistent/path/to/key.pem",
	}
	_, err := NewWechatPay(cfg)
	if err == nil {
		t.Fatal("expected error for nonexistent key file")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestNewWechatPay_TrimmedPathLikeFieldsConsistency(t *testing.T) {
	keyPEM, _ := testGeneratePrivateKeyPEM(t)
	keyPath := testWriteFile(t, "merchant_private_key.pem", keyPEM)

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      " \n\t" + keyPath + "\t ",
		PlatformCert:    "  \n\t  ",
	}

	_, err := NewWechatPay(cfg)
	if err == nil {
		return
	}

	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}

	if pe.Kind == ErrKindInvalidParam && strings.Contains(pe.Message, "failed to load merchant private key from file") {
		t.Fatalf("private key path should be trimmed before loading, got: %v", err)
	}
	if pe.Kind == ErrKindInvalidParam && strings.Contains(pe.Message, "failed to load platform certificate from file") {
		t.Fatalf("whitespace PlatformCert should be treated as empty (auto-cert mode), got: %v", err)
	}
}

func TestNewWechatPay_AutoCertMode_ErrorPath(t *testing.T) {
	// Auto-cert mode is triggered when PlatformCert is empty.
	// The SDK's auto-cert initialization contacts WeChat Pay servers to download
	// platform certificates. Without network access, core.NewClient will fail.
	// This test verifies that:
	//   1. Config validation and key loading succeed (no ErrKindInvalidParam).
	//   2. The auto-cert code path is exercised (error comes from SDK client init, not config).
	keyPEM, _ := testGeneratePrivateKeyPEM(t)

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901", // 32 bytes
		PrivateKey:      keyPEM,
		PlatformCert:    "", // empty triggers auto-cert mode
	}

	_, err := NewWechatPay(cfg)
	// Auto-cert mode requires network access to download certificates.
	// In a test environment without connectivity to WeChat Pay servers,
	// this should fail with a platform error, NOT a validation error.
	if err == nil {
		// If it somehow succeeds (e.g., running in a network-enabled environment),
		// that's also acceptable — the auto-cert path was exercised.
		return
	}

	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	// The error must come from the auto-cert SDK initialization (ErrKindPlatform),
	// not from config validation (ErrKindInvalidParam).
	if pe.Kind != ErrKindPlatform {
		t.Errorf("kind=%v; want ErrKindPlatform (auto-cert init failure, not config validation)", pe.Kind)
	}
	if !strings.Contains(pe.Message, "auto-cert") {
		t.Errorf("message=%q; want substring %q", pe.Message, "auto-cert")
	}
}

func TestNewWechatPay_LocalCertMode_PEMContent(t *testing.T) {
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901", // 32 bytes
		PrivateKey:      keyPEM,
		PlatformCert:    certPEM,
	}

	provider, err := NewWechatPay(cfg)
	if err != nil {
		t.Fatalf("NewWechatPay() error: %v", err)
	}
	if provider == nil {
		t.Fatal("expected non-nil provider")
	}

	// Verify it's a *wechatPay with all fields populated.
	wp, ok := provider.(*wechatPay)
	if !ok {
		t.Fatalf("expected *wechatPay, got %T", provider)
	}
	if wp.client == nil {
		t.Error("client is nil")
	}
	if wp.jsapiSvc == nil {
		t.Error("jsapiSvc is nil")
	}
	if wp.nativeSvc == nil {
		t.Error("nativeSvc is nil")
	}
	if wp.h5Svc == nil {
		t.Error("h5Svc is nil")
	}
	if wp.appSvc == nil {
		t.Error("appSvc is nil")
	}
	if wp.refundSvc == nil {
		t.Error("refundSvc is nil")
	}
	if wp.notifyHandler == nil {
		t.Error("notifyHandler is nil")
	}
	if wp.config.AppID != "wx_test_appid" {
		t.Errorf("config.AppID=%q; want %q", wp.config.AppID, "wx_test_appid")
	}
	if wp.opts == nil {
		t.Error("opts is nil")
	}
}

func TestNewWechatPay_LocalCertMode_FilePaths(t *testing.T) {
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	keyPath := testWriteFile(t, "private_key.pem", keyPEM)
	certPath := testWriteFile(t, "platform_cert.pem", certPEM)

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      keyPath,
		PlatformCert:    certPath,
	}

	provider, err := NewWechatPay(cfg)
	if err != nil {
		t.Fatalf("NewWechatPay() error: %v", err)
	}
	if provider == nil {
		t.Fatal("expected non-nil provider")
	}

	wp := provider.(*wechatPay)
	if wp.client == nil {
		t.Error("client is nil")
	}
	if wp.notifyHandler == nil {
		t.Error("notifyHandler is nil")
	}
}

func TestNewWechatPay_InvalidPlatformCertPEM(t *testing.T) {
	keyPEM, _ := testGeneratePrivateKeyPEM(t)

	cfg := WechatPayConfig{
		AppID:           "wx123",
		MchID:           "1234567890",
		MchCertSerialNo: "SERIAL123",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      keyPEM,
		PlatformCert:    "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----",
	}

	_, err := NewWechatPay(cfg)
	if err == nil {
		t.Fatal("expected error for invalid platform cert")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestNewWechatPay_InvalidPlatformCertFilePath(t *testing.T) {
	keyPEM, _ := testGeneratePrivateKeyPEM(t)

	cfg := WechatPayConfig{
		AppID:           "wx123",
		MchID:           "1234567890",
		MchCertSerialNo: "SERIAL123",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      keyPEM,
		PlatformCert:    "/nonexistent/cert.pem",
	}

	_, err := NewWechatPay(cfg)
	if err == nil {
		t.Fatal("expected error for nonexistent platform cert file")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
}

func TestNewWechatPay_WithOptions(t *testing.T) {
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	// Use a custom logger to verify options are applied.
	logged := false
	logger := &testLogger{infoFn: func(msg string, kv ...interface{}) { logged = true }}

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      keyPEM,
		PlatformCert:    certPEM,
	}

	provider, err := NewWechatPay(cfg, WithLogger(logger))
	if err != nil {
		t.Fatalf("NewWechatPay() error: %v", err)
	}

	wp := provider.(*wechatPay)
	if wp.opts == nil {
		t.Fatal("opts is nil")
	}
	// Trigger logger to verify it was set.
	wp.opts.logger.Info(context.Background(), "test")
	if !logged {
		t.Error("custom logger was not applied")
	}
}

func TestNewWechatPay_ImplementsPaymentProvider(t *testing.T) {
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	cfg := WechatPayConfig{
		AppID:           "wx_test_appid",
		MchID:           "1234567890",
		MchCertSerialNo: "TESTSERIAL001",
		MchAPIv3Key:     "01234567890123456789012345678901",
		PrivateKey:      keyPEM,
		PlatformCert:    certPEM,
	}

	provider, err := NewWechatPay(cfg)
	if err != nil {
		t.Fatalf("NewWechatPay() error: %v", err)
	}

	// Compile-time check is in wechat.go, but verify at runtime too.
	var _ PaymentProvider = provider
}

// --- helpers ---

type testLogger struct {
	infoFn  func(msg string, kv ...interface{})
	errorFn func(msg string, kv ...interface{})
}

func (l *testLogger) Info(_ context.Context, msg string, kv ...interface{}) {
	if l.infoFn != nil {
		l.infoFn(msg, kv...)
	}
}
func (l *testLogger) Error(_ context.Context, msg string, kv ...interface{}) {
	if l.errorFn != nil {
		l.errorFn(msg, kv...)
	}
}

// errorTransport is a http.RoundTripper that always returns an error.
type errorTransport struct{}

func (*errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("mock: connection refused")
}

// testNewWechatPayWithErrorTransport creates a wechatPay backed by a transport that
// always fails, useful for testing SDK error wrapping paths.
func testNewWechatPayWithErrorTransport(t *testing.T) *wechatPay {
	t.Helper()
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	mchPrivateKey, err := utils.LoadPrivateKey(keyPEM)
	if err != nil {
		t.Fatalf("load private key: %v", err)
	}
	wechatPayCert, err := utils.LoadCertificate(certPEM)
	if err != nil {
		t.Fatalf("load certificate: %v", err)
	}

	httpClient := &http.Client{Transport: &errorTransport{}}
	clientOpts := []core.ClientOption{
		option.WithMerchantCredential("1234567890", "SERIAL001", mchPrivateKey),
		option.WithWechatPayCertificate([]*x509.Certificate{wechatPayCert}),
		option.WithHTTPClient(httpClient),
	}

	client, err := core.NewClient(context.Background(), clientOpts...)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	return &wechatPay{
		client:    client,
		jsapiSvc:  &jsapi.JsapiApiService{Client: client},
		nativeSvc: &native.NativeApiService{Client: client},
		h5Svc:     &h5.H5ApiService{Client: client},
		appSvc:    &app.AppApiService{Client: client},
		refundSvc: &refunddomestic.RefundsApiService{Client: client},
		config: WechatPayConfig{
			AppID: "wx_test_appid",
			MchID: "1234567890",
		},
		opts: applyOptions(nil),
	}
}

func TestWechatPay_CreateOrder_Validation(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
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
			name: "amount zero",
			req: CreateOrderRequest{
				OutTradeNo: "order001",
			},
			want: "Amount must be greater than 0",
		},
		{
			name: "missing Description",
			req: CreateOrderRequest{
				OutTradeNo: "order001",
				Amount:     100,
			},
			want: "Description is required",
		},
		{
			name: "invalid PayMethod",
			req: CreateOrderRequest{
				OutTradeNo:  "order001",
				Amount:      100,
				Description: "test",
			},
			want: "PayMethod is invalid",
		},
		{
			name: "missing NotifyURL",
			req: CreateOrderRequest{
				OutTradeNo:  "order001",
				Amount:      100,
				Description: "test",
				PayMethod:   PayMethodNative,
			},
			want: "NotifyURL is required",
		},
		{
			name: "JSAPI missing OpenID",
			req: CreateOrderRequest{
				OutTradeNo:  "order001",
				Amount:      100,
				Description: "test",
				PayMethod:   PayMethodJSAPI,
				NotifyURL:   "https://example.com/notify",
			},
			want: "OpenID is required for JSAPI payment",
		},
		{
			name: "H5 missing ClientIP",
			req: CreateOrderRequest{
				OutTradeNo:  "order001",
				Amount:      100,
				Description: "test",
				PayMethod:   PayMethodH5,
				NotifyURL:   "https://example.com/notify",
			},
			want: "ClientIP is required for H5 payment",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := wp.CreateOrder(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindInvalidParam {
				t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error=%q; want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestWechatPay_CreateOrder_PCUnsupported(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	req := CreateOrderRequest{
		OutTradeNo:  "order001",
		Amount:      100,
		Description: "test",
		PayMethod:   PayMethodPC,
		NotifyURL:   "https://example.com/notify",
	}

	_, err := wp.CreateOrder(ctx, req)
	if err == nil {
		t.Fatal("expected error for PC payment, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "PC") {
		t.Errorf("message=%q; want substring %q", pe.Message, "PC")
	}
}

func TestWechatPay_CreateOrder_SDKError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	tests := []struct {
		name string
		req  CreateOrderRequest
		want string
	}{
		{
			name: "JSAPI SDK error",
			req: CreateOrderRequest{
				OutTradeNo:  "order001",
				Amount:      100,
				Description: "test",
				PayMethod:   PayMethodJSAPI,
				NotifyURL:   "https://example.com/notify",
				OpenID:      "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o",
			},
			want: "JSAPI prepay failed",
		},
		{
			name: "Native SDK error",
			req: CreateOrderRequest{
				OutTradeNo:  "order002",
				Amount:      200,
				Description: "test native",
				PayMethod:   PayMethodNative,
				NotifyURL:   "https://example.com/notify",
			},
			want: "Native prepay failed",
		},
		{
			name: "H5 SDK error",
			req: CreateOrderRequest{
				OutTradeNo:  "order003",
				Amount:      300,
				Description: "test h5",
				PayMethod:   PayMethodH5,
				NotifyURL:   "https://example.com/notify",
				ClientIP:    "192.168.1.1",
			},
			want: "H5 prepay failed",
		},
		{
			name: "App SDK error",
			req: CreateOrderRequest{
				OutTradeNo:  "order004",
				Amount:      400,
				Description: "test app",
				PayMethod:   PayMethodApp,
				NotifyURL:   "https://example.com/notify",
			},
			want: "App prepay failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := wp.CreateOrder(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindNetwork {
				t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
			}
			if !strings.Contains(pe.Message, tt.want) {
				t.Errorf("message=%q; want substring %q", pe.Message, tt.want)
			}
			if pe.Err == nil {
				t.Error("expected wrapped error, got nil")
			}
		})
	}
}

func TestDerefString(t *testing.T) {
	tests := []struct {
		name string
		in   *string
		want string
	}{
		{name: "nil", in: nil, want: ""},
		{name: "empty", in: core.String(""), want: ""},
		{name: "value", in: core.String("hello"), want: "hello"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := derefString(tt.in); got != tt.want {
				t.Errorf("derefString()=%q; want %q", got, tt.want)
			}
		})
	}
}

func TestDerefInt64(t *testing.T) {
	tests := []struct {
		name string
		in   *int64
		want int64
	}{
		{name: "nil", in: nil, want: 0},
		{name: "zero", in: core.Int64(0), want: 0},
		{name: "positive", in: core.Int64(100), want: 100},
		{name: "negative", in: core.Int64(-50), want: -50},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := derefInt64(tt.in); got != tt.want {
				t.Errorf("derefInt64()=%d; want %d", got, tt.want)
			}
		})
	}
}

func TestMapTradeState(t *testing.T) {
	tests := []struct {
		state string
		want  OrderStatus
	}{
		{"SUCCESS", OrderStatusPaid},
		{"NOTPAY", OrderStatusPending},
		{"CLOSED", OrderStatusClosed},
		{"PAYERROR", OrderStatusClosed},
		{"REVOKED", OrderStatusClosed},
		{"REFUND", OrderStatusRefunding},
		{"USERPAYING", OrderStatusPending},
		{"UNKNOWN", OrderStatusPending},
		{"", OrderStatusPending},
	}
	for _, tt := range tests {
		t.Run(tt.state, func(t *testing.T) {
			if got := mapTradeState(tt.state); got != tt.want {
				t.Errorf("mapTradeState(%q)=%v; want %v", tt.state, got, tt.want)
			}
		})
	}
}

func TestMapWechatErrorKind(t *testing.T) {
	tests := []struct {
		code string
		want ErrorKind
	}{
		{code: "ORDERNOTEXIST", want: ErrKindOrderNotFound},
		{code: "ORDERPAID", want: ErrKindOrderPaid},
		{code: "ORDERCLOSED", want: ErrKindOrderClosed},
		{code: "NOTENOUGH", want: ErrKindInsufficientBalance},
		{code: "PARAM_ERROR", want: ErrKindInvalidParam},
		{code: "UNKNOWN", want: ErrKindPlatform},
	}

	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			if got := mapWechatErrorKind(tt.code); got != tt.want {
				t.Errorf("mapWechatErrorKind(%q)=%v; want %v", tt.code, got, tt.want)
			}
		})
	}
}

func TestWrapWechatError(t *testing.T) {
	t.Run("api error mapped", func(t *testing.T) {
		err := wrapWechatError(&core.APIError{Code: "ORDERPAID", Message: "订单已支付"}, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindOrderPaid {
			t.Errorf("kind=%v; want ErrKindOrderPaid", pe.Kind)
		}
		if pe.Code != "ORDERPAID" {
			t.Errorf("code=%q; want %q", pe.Code, "ORDERPAID")
		}
		if pe.Message != "订单已支付" {
			t.Errorf("message=%q; want %q", pe.Message, "订单已支付")
		}
	})

	t.Run("api error fallback message", func(t *testing.T) {
		err := wrapWechatError(&core.APIError{Code: "ORDERNOTEXIST"}, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Message != "fallback" {
			t.Errorf("message=%q; want %q", pe.Message, "fallback")
		}
	})

	t.Run("network error mapped", func(t *testing.T) {
		err := wrapWechatError(context.DeadlineExceeded, "fallback")
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindNetwork {
			t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
		}
		if pe.Message != "fallback" {
			t.Errorf("message=%q; want %q", pe.Message, "fallback")
		}
	})
}

func TestBuildOrderInfo(t *testing.T) {
	wp := &wechatPay{opts: applyOptions(nil)}

	t.Run("nil transaction returns zero value order info", func(t *testing.T) {
		info := wp.buildOrderInfo(context.Background(), nil)

		if info == nil {
			t.Fatal("buildOrderInfo() returned nil; want non-nil zero-value OrderInfo")
		}

		want := OrderInfo{}
		if !reflect.DeepEqual(*info, want) {
			t.Errorf("buildOrderInfo() mismatch:\ngot  %+v\nwant %+v", *info, want)
		}
	})

	t.Run("all fields populated", func(t *testing.T) {
		resp := &payments.Transaction{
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

		info := wp.buildOrderInfo(context.Background(), resp)

		wantTime, _ := time.Parse(time.RFC3339, "2026-02-28T12:00:00+08:00")
		want := OrderInfo{
			OutTradeNo:    "order001",
			TransactionID: "txn_123",
			Status:        OrderStatusPaid,
			Attach:        "extra-data",
			Amount:        1000,
			PaidAmount:    900,
			PayerOpenID:   "oOpenID123",
			PaidAt:        wantTime,
		}
		if !reflect.DeepEqual(*info, want) {
			t.Errorf("buildOrderInfo() mismatch:\ngot  %+v\nwant %+v", *info, want)
		}
	})

	t.Run("nil Amount Payer and SuccessTime", func(t *testing.T) {
		resp := &payments.Transaction{
			OutTradeNo: core.String("order002"),
			TradeState: core.String("NOTPAY"),
		}

		info := wp.buildOrderInfo(context.Background(), resp)

		want := OrderInfo{
			OutTradeNo: "order002",
			Status:     OrderStatusPending,
		}
		if !reflect.DeepEqual(*info, want) {
			t.Errorf("buildOrderInfo() mismatch:\ngot  %+v\nwant %+v", *info, want)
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

		resp := &payments.Transaction{
			OutTradeNo:  core.String("order003"),
			TradeState:  core.String("SUCCESS"),
			SuccessTime: core.String("not-a-timestamp"),
		}

		info := wpWithLogger.buildOrderInfo(context.Background(), resp)

		if !info.PaidAt.IsZero() {
			t.Errorf("PaidAt=%v; want zero for unparseable time", info.PaidAt)
		}
		if !logged {
			t.Error("expected logger.Info to be called for parse failure")
		}
	})

	t.Run("empty SuccessTime string", func(t *testing.T) {
		resp := &payments.Transaction{
			OutTradeNo:  core.String("order004"),
			TradeState:  core.String("NOTPAY"),
			SuccessTime: core.String(""),
		}

		info := wp.buildOrderInfo(context.Background(), resp)

		if !info.PaidAt.IsZero() {
			t.Errorf("PaidAt=%v; want zero for empty SuccessTime", info.PaidAt)
		}
	})
}

func TestWechatPay_QueryOrder_SDKError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	_, err := wp.QueryOrder(ctx, "order001")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
	}
	if !strings.Contains(pe.Message, "query order failed") {
		t.Errorf("message=%q; want substring %q", pe.Message, "query order failed")
	}
	if pe.Err == nil {
		t.Error("expected wrapped error, got nil")
	}
}

func TestWechatPay_QueryOrder_ValidationError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	_, err := wp.QueryOrder(ctx, "")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "OutTradeNo") {
		t.Errorf("message=%q; want substring %q", pe.Message, "OutTradeNo")
	}
}

func TestWechatPay_CloseOrder_SDKError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	err := wp.CloseOrder(ctx, "order001")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
	}
	if !strings.Contains(pe.Message, "close order failed") {
		t.Errorf("message=%q; want substring %q", pe.Message, "close order failed")
	}
	if pe.Err == nil {
		t.Error("expected wrapped error, got nil")
	}
}

func TestWechatPay_CloseOrder_ValidationError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	err := wp.CloseOrder(ctx, "")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, "OutTradeNo") {
		t.Errorf("message=%q; want substring %q", pe.Message, "OutTradeNo")
	}
}

func TestMapRefundStatus(t *testing.T) {
	processing := refunddomestic.STATUS_PROCESSING
	success := refunddomestic.STATUS_SUCCESS
	closed := refunddomestic.STATUS_CLOSED
	abnormal := refunddomestic.STATUS_ABNORMAL
	unknown := refunddomestic.Status("UNKNOWN")

	tests := []struct {
		name   string
		status *refunddomestic.Status
		want   RefundStatus
	}{
		{name: "nil", status: nil, want: RefundStatusProcessing},
		{name: "PROCESSING", status: &processing, want: RefundStatusProcessing},
		{name: "SUCCESS", status: &success, want: RefundStatusSuccess},
		{name: "CLOSED", status: &closed, want: RefundStatusClosed},
		{name: "ABNORMAL", status: &abnormal, want: RefundStatusAbnormal},
		{name: "unknown", status: &unknown, want: RefundStatusProcessing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mapRefundStatus(tt.status); got != tt.want {
				t.Errorf("mapRefundStatus()=%v; want %v", got, tt.want)
			}
		})
	}
}

func TestWechatPay_Refund_Validation(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	tests := []struct {
		name string
		req  RefundRequest
		want string
	}{
		{
			name: "missing OutTradeNo",
			req:  RefundRequest{},
			want: "OutTradeNo is required",
		},
		{
			name: "missing OutRefundNo",
			req:  RefundRequest{OutTradeNo: "order001"},
			want: "OutRefundNo is required",
		},
		{
			name: "zero RefundAmount",
			req:  RefundRequest{OutTradeNo: "order001", OutRefundNo: "refund001"},
			want: "RefundAmount must be greater than 0",
		},
		{
			name: "zero TotalAmount",
			req:  RefundRequest{OutTradeNo: "order001", OutRefundNo: "refund001", RefundAmount: 100},
			want: "TotalAmount must be greater than 0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := wp.Refund(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var pe *PayError
			if !errors.As(err, &pe) {
				t.Fatalf("expected *PayError, got %T: %v", err, err)
			}
			if pe.Kind != ErrKindInvalidParam {
				t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error=%q; want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestWechatPay_Refund_SDKError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	req := RefundRequest{
		OutTradeNo:   "order001",
		OutRefundNo:  "refund001",
		RefundAmount: 100,
		TotalAmount:  200,
		Reason:       "test refund",
		NotifyURL:    "https://example.com/refund-notify",
	}

	_, err := wp.Refund(ctx, req)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
	}
	if !strings.Contains(pe.Message, "refund failed") {
		t.Errorf("message=%q; want substring %q", pe.Message, "refund failed")
	}
	if pe.Err == nil {
		t.Error("expected wrapped error, got nil")
	}
}

func TestWechatPay_QueryRefund_SDKError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	_, err := wp.QueryRefund(ctx, "order001", "refund001")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindNetwork {
		t.Errorf("kind=%v; want ErrKindNetwork", pe.Kind)
	}
	if !strings.Contains(pe.Message, "query refund failed") {
		t.Errorf("message=%q; want substring %q", pe.Message, "query refund failed")
	}
	if pe.Err == nil {
		t.Error("expected wrapped error, got nil")
	}
}

func TestWechatPay_QueryRefund_ValidationError(t *testing.T) {
	wp := testNewWechatPayWithErrorTransport(t)
	ctx := context.Background()

	t.Run("missing OutRefundNo", func(t *testing.T) {
		_, err := wp.QueryRefund(ctx, "order001", "")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		var pe *PayError
		if !errors.As(err, &pe) {
			t.Fatalf("expected *PayError, got %T: %v", err, err)
		}
		if pe.Kind != ErrKindInvalidParam {
			t.Errorf("kind=%v; want ErrKindInvalidParam", pe.Kind)
		}
		if !strings.Contains(pe.Message, "OutRefundNo") {
			t.Errorf("message=%q; want substring %q", pe.Message, "OutRefundNo")
		}
	})
}

func TestWechatPay_QueryRefund_AllowsEmptyOutTradeNo(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		if req.Method != http.MethodGet {
			t.Fatalf("method=%s; want %s", req.Method, http.MethodGet)
		}
		if !strings.Contains(req.URL.Path, "/v3/refund/domestic/refunds/refund001") {
			t.Fatalf("path=%q; want contains %q", req.URL.Path, "/v3/refund/domestic/refunds/refund001")
		}

		refund := map[string]interface{}{
			"refund_id":     "rf_query_mock",
			"out_refund_no": "refund001",
			"out_trade_no":  "order001",
			"status":        "SUCCESS",
			"success_time":  "2026-02-28T14:30:00+08:00",
			"amount": map[string]interface{}{
				"total":  200,
				"refund": 100,
			},
		}
		body, _ := json.Marshal(refund)
		return 200, body
	})

	info, err := wp.QueryRefund(context.Background(), "", "refund001")
	if err != nil {
		t.Fatalf("QueryRefund() error: %v", err)
	}
	if info.OutRefundNo != "refund001" {
		t.Errorf("OutRefundNo=%q; want %q", info.OutRefundNo, "refund001")
	}
	if info.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", info.Status, RefundStatusSuccess)
	}
	if info.RefundAmount != 100 {
		t.Errorf("RefundAmount=%d; want %d", info.RefundAmount, 100)
	}
}

// --- httptest mock infrastructure ---

// mockSignedTransport is an http.RoundTripper that returns properly signed
// HTTP responses, allowing full round-trip testing through the WeChat Pay
// SDK's response signature verifier.
type mockSignedTransport struct {
	t        *testing.T
	key      *rsa.PrivateKey // platform private key for signing responses
	serialNo string          // hex-formatted certificate serial number
	handler  func(req *http.Request) (statusCode int, body []byte)
}

func (m *mockSignedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	statusCode, body := m.handler(req)

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := "mock-nonce-for-test"

	// Build signature message per WeChat Pay API v3 spec:
	// timestamp + "\n" + nonce + "\n" + body + "\n"
	message := fmt.Sprintf("%s\n%s\n%s\n", timestamp, nonce, string(body))
	hashed := sha256.Sum256([]byte(message))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, hashed[:])
	if err != nil {
		m.t.Fatalf("sign mock response: %v", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	header := http.Header{
		"Content-Type":        {"application/json"},
		"Wechatpay-Timestamp": {timestamp},
		"Wechatpay-Nonce":     {nonce},
		"Wechatpay-Serial":    {m.serialNo},
		"Wechatpay-Signature": {sigB64},
		"Request-Id":          {"mock-request-id"},
	}

	return &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d OK", statusCode),
		Header:     header,
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

// testNewWechatPayWithMockTransport creates a wechatPay backed by a mock transport
// that returns properly signed responses, useful for testing success paths.
func testNewWechatPayWithMockTransport(t *testing.T, handler func(req *http.Request) (int, []byte)) *wechatPay {
	t.Helper()
	keyPEM, key := testGeneratePrivateKeyPEM(t)
	certPEM := testGenerateCertPEM(t, key)

	mchPrivateKey, err := utils.LoadPrivateKey(keyPEM)
	if err != nil {
		t.Fatalf("load private key: %v", err)
	}
	wechatPayCert, err := utils.LoadCertificate(certPEM)
	if err != nil {
		t.Fatalf("load certificate: %v", err)
	}

	serialNo := fmt.Sprintf("%X", wechatPayCert.SerialNumber.Bytes())

	httpClient := &http.Client{
		Transport: &mockSignedTransport{
			t:        t,
			key:      key,
			serialNo: serialNo,
			handler:  handler,
		},
	}

	clientOpts := []core.ClientOption{
		option.WithMerchantCredential("1234567890", "SERIAL001", mchPrivateKey),
		option.WithWechatPayCertificate([]*x509.Certificate{wechatPayCert}),
		option.WithHTTPClient(httpClient),
	}

	client, err := core.NewClient(context.Background(), clientOpts...)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	return &wechatPay{
		client:    client,
		jsapiSvc:  &jsapi.JsapiApiService{Client: client},
		nativeSvc: &native.NativeApiService{Client: client},
		h5Svc:     &h5.H5ApiService{Client: client},
		appSvc:    &app.AppApiService{Client: client},
		refundSvc: &refunddomestic.RefundsApiService{Client: client},
		config: WechatPayConfig{
			AppID: "wx_test_appid",
			MchID: "1234567890",
		},
		opts: applyOptions(nil),
	}
}

// --- CreateOrder success path tests ---

func TestWechatPay_CreateOrder_NativeSuccess(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		body, _ := json.Marshal(map[string]string{"code_url": "weixin://wxpay/bizpayurl?test=123"})
		return 200, body
	})

	resp, err := wp.CreateOrder(context.Background(), CreateOrderRequest{
		OutTradeNo:  "order001",
		Amount:      100,
		Description: "test native",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
	})
	if err != nil {
		t.Fatalf("CreateOrder() error: %v", err)
	}
	if resp.CodeURL != "weixin://wxpay/bizpayurl?test=123" {
		t.Errorf("CodeURL=%q; want %q", resp.CodeURL, "weixin://wxpay/bizpayurl?test=123")
	}
}

func TestWechatPay_CreateOrder_NativeWithAttach(t *testing.T) {
	var capturedBody map[string]interface{}
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		rawBody, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(rawBody, &capturedBody)
		body, _ := json.Marshal(map[string]string{"code_url": "weixin://wxpay/test"})
		return 200, body
	})

	_, err := wp.CreateOrder(context.Background(), CreateOrderRequest{
		OutTradeNo:  "order002",
		Amount:      200,
		Description: "test attach",
		PayMethod:   PayMethodNative,
		NotifyURL:   "https://example.com/notify",
		Attach:      "extra-data",
	})
	if err != nil {
		t.Fatalf("CreateOrder() error: %v", err)
	}
	if capturedBody["attach"] != "extra-data" {
		t.Errorf("attach=%v; want %q", capturedBody["attach"], "extra-data")
	}
}

func TestWechatPay_CreateOrder_H5Success(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		body, _ := json.Marshal(map[string]string{"h5_url": "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb?test=1"})
		return 200, body
	})

	resp, err := wp.CreateOrder(context.Background(), CreateOrderRequest{
		OutTradeNo:  "order001",
		Amount:      100,
		Description: "test h5",
		PayMethod:   PayMethodH5,
		NotifyURL:   "https://example.com/notify",
		ClientIP:    "192.168.1.1",
	})
	if err != nil {
		t.Fatalf("CreateOrder() error: %v", err)
	}
	if resp.H5URL != "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb?test=1" {
		t.Errorf("H5URL=%q; want expected URL", resp.H5URL)
	}
}

func TestWechatPay_CreateOrder_JSAPISuccess(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		// JSAPI Prepay returns prepay_id; SDK constructs payment params locally.
		body, _ := json.Marshal(map[string]string{"prepay_id": "wx_prepay_test_123"})
		return 200, body
	})

	resp, err := wp.CreateOrder(context.Background(), CreateOrderRequest{
		OutTradeNo:  "order001",
		Amount:      100,
		Description: "test jsapi",
		PayMethod:   PayMethodJSAPI,
		NotifyURL:   "https://example.com/notify",
		OpenID:      "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o",
	})
	if err != nil {
		t.Fatalf("CreateOrder() error: %v", err)
	}
	if resp.JSAPIParams == nil {
		t.Fatal("JSAPIParams is nil")
	}
	// SDK fills these locally from the prepay_id.
	for _, key := range []string{"appId", "timeStamp", "nonceStr", "package", "signType", "paySign"} {
		if _, ok := resp.JSAPIParams[key]; !ok {
			t.Errorf("JSAPIParams missing key %q", key)
		}
	}
	if resp.JSAPIParams["appId"] != "wx_test_appid" {
		t.Errorf("appId=%q; want %q", resp.JSAPIParams["appId"], "wx_test_appid")
	}
	if resp.JSAPIParams["signType"] != "RSA" {
		t.Errorf("signType=%q; want %q", resp.JSAPIParams["signType"], "RSA")
	}
	if !strings.Contains(resp.JSAPIParams["package"], "prepay_id=wx_prepay_test_123") {
		t.Errorf("package=%q; want to contain %q", resp.JSAPIParams["package"], "prepay_id=wx_prepay_test_123")
	}
}

func TestWechatPay_CreateOrder_AppSuccess(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		body, _ := json.Marshal(map[string]string{"prepay_id": "wx_prepay_app_test"})
		return 200, body
	})

	resp, err := wp.CreateOrder(context.Background(), CreateOrderRequest{
		OutTradeNo:  "order001",
		Amount:      100,
		Description: "test app",
		PayMethod:   PayMethodApp,
		NotifyURL:   "https://example.com/notify",
	})
	if err != nil {
		t.Fatalf("CreateOrder() error: %v", err)
	}
	if resp.AppParams == nil {
		t.Fatal("AppParams is nil")
	}
	for _, key := range []string{"appId", "partnerId", "prepayId", "package", "nonceStr", "timeStamp", "sign"} {
		if _, ok := resp.AppParams[key]; !ok {
			t.Errorf("AppParams missing key %q", key)
		}
	}
	if resp.AppParams["appId"] != "wx_test_appid" {
		t.Errorf("appId=%q; want %q", resp.AppParams["appId"], "wx_test_appid")
	}
	if resp.AppParams["package"] != "Sign=WXPay" {
		t.Errorf("package=%q; want %q", resp.AppParams["package"], "Sign=WXPay")
	}
}

// --- QueryOrder success path tests ---

func TestWechatPay_QueryOrder_Success(t *testing.T) {
	tests := []struct {
		name       string
		tradeState string
		wantStatus OrderStatus
	}{
		{name: "SUCCESS", tradeState: "SUCCESS", wantStatus: OrderStatusPaid},
		{name: "NOTPAY", tradeState: "NOTPAY", wantStatus: OrderStatusPending},
		{name: "CLOSED", tradeState: "CLOSED", wantStatus: OrderStatusClosed},
		{name: "REFUND", tradeState: "REFUND", wantStatus: OrderStatusRefunding},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
				txn := map[string]interface{}{
					"out_trade_no":   "order001",
					"transaction_id": "txn_mock_123",
					"trade_state":    tt.tradeState,
					"attach":         "test-attach",
					"amount": map[string]interface{}{
						"total":       1000,
						"payer_total": 900,
					},
					"payer": map[string]interface{}{
						"openid": "oOpenID_mock",
					},
				}
				if tt.tradeState == "SUCCESS" {
					txn["success_time"] = "2026-02-28T12:00:00+08:00"
				}
				body, _ := json.Marshal(txn)
				return 200, body
			})

			info, err := wp.QueryOrder(context.Background(), "order001")
			if err != nil {
				t.Fatalf("QueryOrder() error: %v", err)
			}
			if info.OutTradeNo != "order001" {
				t.Errorf("OutTradeNo=%q; want %q", info.OutTradeNo, "order001")
			}
			if info.TransactionID != "txn_mock_123" {
				t.Errorf("TransactionID=%q; want %q", info.TransactionID, "txn_mock_123")
			}
			if info.Status != tt.wantStatus {
				t.Errorf("Status=%v; want %v", info.Status, tt.wantStatus)
			}
			if info.Amount != 1000 {
				t.Errorf("Amount=%d; want %d", info.Amount, 1000)
			}
			if info.PaidAmount != 900 {
				t.Errorf("PaidAmount=%d; want %d", info.PaidAmount, 900)
			}
			if info.PayerOpenID != "oOpenID_mock" {
				t.Errorf("PayerOpenID=%q; want %q", info.PayerOpenID, "oOpenID_mock")
			}
			if info.Attach != "test-attach" {
				t.Errorf("Attach=%q; want %q", info.Attach, "test-attach")
			}
			if tt.tradeState == "SUCCESS" {
				wantTime, _ := time.Parse(time.RFC3339, "2026-02-28T12:00:00+08:00")
				if !info.PaidAt.Equal(wantTime) {
					t.Errorf("PaidAt=%v; want %v", info.PaidAt, wantTime)
				}
			}
		})
	}
}

// --- CloseOrder success path test ---

func TestWechatPay_CloseOrder_Success(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		// CloseOrder returns 204 No Content.
		return 204, []byte{}
	})

	err := wp.CloseOrder(context.Background(), "order001")
	if err != nil {
		t.Fatalf("CloseOrder() error: %v", err)
	}
}

// --- Refund success path test ---

func TestWechatPay_Refund_Success(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		refund := map[string]interface{}{
			"refund_id":             "rf_mock_456",
			"out_refund_no":         "refund001",
			"out_trade_no":          "order001",
			"transaction_id":        "txn_mock_123",
			"channel":               "ORIGINAL",
			"user_received_account": "招商银行信用卡0403",
			"status":                "PROCESSING",
			"amount": map[string]interface{}{
				"total":             200,
				"refund":            100,
				"payer_total":       200,
				"payer_refund":      100,
				"settlement_refund": 100,
				"settlement_total":  200,
				"discount_refund":   0,
				"currency":          "CNY",
			},
		}
		body, _ := json.Marshal(refund)
		return 200, body
	})

	resp, err := wp.Refund(context.Background(), RefundRequest{
		OutTradeNo:   "order001",
		OutRefundNo:  "refund001",
		RefundAmount: 100,
		TotalAmount:  200,
		Reason:       "test refund",
		NotifyURL:    "https://example.com/refund-notify",
	})
	if err != nil {
		t.Fatalf("Refund() error: %v", err)
	}
	if resp.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo=%q; want %q", resp.OutTradeNo, "order001")
	}
	if resp.OutRefundNo != "refund001" {
		t.Errorf("OutRefundNo=%q; want %q", resp.OutRefundNo, "refund001")
	}
	if resp.RefundID != "rf_mock_456" {
		t.Errorf("RefundID=%q; want %q", resp.RefundID, "rf_mock_456")
	}
	if resp.RefundAmount != 100 {
		t.Errorf("RefundAmount=%d; want %d", resp.RefundAmount, 100)
	}
	if resp.Status != RefundStatusProcessing {
		t.Errorf("Status=%v; want %v", resp.Status, RefundStatusProcessing)
	}
}

func TestWechatPay_Refund_SuccessStatus(t *testing.T) {
	wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
		refund := map[string]interface{}{
			"refund_id":             "rf_mock_789",
			"out_refund_no":         "refund002",
			"out_trade_no":          "order002",
			"transaction_id":        "txn_mock_456",
			"channel":               "ORIGINAL",
			"user_received_account": "支付用户零钱",
			"status":                "SUCCESS",
			"success_time":          "2026-02-28T14:00:00+08:00",
			"amount": map[string]interface{}{
				"total":             500,
				"refund":            300,
				"payer_total":       500,
				"payer_refund":      300,
				"settlement_refund": 300,
				"settlement_total":  500,
				"discount_refund":   0,
				"currency":          "CNY",
			},
		}
		body, _ := json.Marshal(refund)
		return 200, body
	})

	resp, err := wp.Refund(context.Background(), RefundRequest{
		OutTradeNo:   "order002",
		OutRefundNo:  "refund002",
		RefundAmount: 300,
		TotalAmount:  500,
	})
	if err != nil {
		t.Fatalf("Refund() error: %v", err)
	}
	if resp.Status != RefundStatusSuccess {
		t.Errorf("Status=%v; want %v", resp.Status, RefundStatusSuccess)
	}
	if resp.RefundAmount != 300 {
		t.Errorf("RefundAmount=%d; want %d", resp.RefundAmount, 300)
	}
}

// --- QueryRefund success path tests ---

func TestWechatPay_QueryRefund_Success(t *testing.T) {
	tests := []struct {
		name       string
		status     string
		wantStatus RefundStatus
	}{
		{name: "PROCESSING", status: "PROCESSING", wantStatus: RefundStatusProcessing},
		{name: "SUCCESS", status: "SUCCESS", wantStatus: RefundStatusSuccess},
		{name: "CLOSED", status: "CLOSED", wantStatus: RefundStatusClosed},
		{name: "ABNORMAL", status: "ABNORMAL", wantStatus: RefundStatusAbnormal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wp := testNewWechatPayWithMockTransport(t, func(req *http.Request) (int, []byte) {
				refund := map[string]interface{}{
					"refund_id":             "rf_query_mock",
					"out_refund_no":         "refund001",
					"out_trade_no":          "order001",
					"transaction_id":        "txn_mock_123",
					"channel":               "ORIGINAL",
					"user_received_account": "支付用户零钱",
					"status":                tt.status,
					"amount": map[string]interface{}{
						"total":             200,
						"refund":            100,
						"payer_total":       200,
						"payer_refund":      100,
						"settlement_refund": 100,
						"settlement_total":  200,
						"discount_refund":   0,
						"currency":          "CNY",
					},
				}
				if tt.status == "SUCCESS" {
					refund["success_time"] = "2026-02-28T14:30:00+08:00"
				}
				body, _ := json.Marshal(refund)
				return 200, body
			})

			info, err := wp.QueryRefund(context.Background(), "order001", "refund001")
			if err != nil {
				t.Fatalf("QueryRefund() error: %v", err)
			}
			if info.OutTradeNo != "order001" {
				t.Errorf("OutTradeNo=%q; want %q", info.OutTradeNo, "order001")
			}
			if info.OutRefundNo != "refund001" {
				t.Errorf("OutRefundNo=%q; want %q", info.OutRefundNo, "refund001")
			}
			if info.RefundID != "rf_query_mock" {
				t.Errorf("RefundID=%q; want %q", info.RefundID, "rf_query_mock")
			}
			if info.RefundAmount != 100 {
				t.Errorf("RefundAmount=%d; want %d", info.RefundAmount, 100)
			}
			if info.Status != tt.wantStatus {
				t.Errorf("Status=%v; want %v", info.Status, tt.wantStatus)
			}
			if tt.status == "SUCCESS" {
				wantTime, _ := time.Parse(time.RFC3339, "2026-02-28T14:30:00+08:00")
				if !info.SuccessTime.Equal(wantTime) {
					t.Errorf("SuccessTime=%v; want %v", info.SuccessTime, wantTime)
				}
			}
		})
	}
}
