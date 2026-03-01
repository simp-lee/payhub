package payhub

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/wechatpay-apiv3/wechatpay-go/core"
	"github.com/wechatpay-apiv3/wechatpay-go/core/auth/verifiers"
	"github.com/wechatpay-apiv3/wechatpay-go/core/downloader"
	"github.com/wechatpay-apiv3/wechatpay-go/core/notify"
	"github.com/wechatpay-apiv3/wechatpay-go/core/option"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/app"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/h5"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/jsapi"
	"github.com/wechatpay-apiv3/wechatpay-go/services/payments/native"
	"github.com/wechatpay-apiv3/wechatpay-go/services/refunddomestic"
	"github.com/wechatpay-apiv3/wechatpay-go/utils"
)

// notifyParser abstracts the ParseNotifyRequest method of notify.Handler,
// allowing the concrete handler to be replaced with a mock in tests.
type notifyParser interface {
	ParseNotifyRequest(ctx context.Context, request *http.Request, content interface{}) (*notify.Request, error)
}

// wechatPay implements PaymentProvider for WeChat Pay.
type wechatPay struct {
	client        *core.Client
	jsapiSvc      *jsapi.JsapiApiService
	nativeSvc     *native.NativeApiService
	h5Svc         *h5.H5ApiService
	appSvc        *app.AppApiService
	refundSvc     *refunddomestic.RefundsApiService
	notifyHandler notifyParser
	config        WechatPayConfig
	opts          *options
}

// NewWechatPay creates a new WeChat Pay PaymentProvider.
//
// It validates the configuration, loads the merchant private key, initializes the
// WeChat Pay SDK client with either auto-certificate mode (when PlatformCert is empty)
// or local-certificate mode (when PlatformCert is provided), and sets up all
// payment API services and the notification handler.
func NewWechatPay(cfg WechatPayConfig, opts ...Option) (PaymentProvider, error) {
	// 1. Validate config.
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	o := applyOptions(opts)

	// 2. Load merchant private key.
	var mchPrivateKey *rsa.PrivateKey
	if isPEMContent(cfg.PrivateKey) {
		pk, err := utils.LoadPrivateKey(cfg.PrivateKey)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load merchant private key from PEM content",
				Err:     err,
			}
		}
		mchPrivateKey = pk
	} else {
		pk, err := utils.LoadPrivateKeyWithPath(cfg.PrivateKey)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: fmt.Sprintf("failed to load merchant private key from file: %s", cfg.PrivateKey),
				Err:     err,
			}
		}
		mchPrivateKey = pk
	}

	ctx := context.Background()

	// 3. Build client options and notify handler based on cert mode.
	var clientOpts []core.ClientOption
	var notifyHandler *notify.Handler

	if cfg.PlatformCert == "" {
		// Auto-certificate mode: SDK downloads and manages platform certificates automatically.
		clientOpts = append(clientOpts,
			option.WithWechatPayAutoAuthCipher(cfg.MchID, cfg.MchCertSerialNo, mchPrivateKey, cfg.MchAPIv3Key),
		)

		// Set custom HTTP client if provided.
		if o.httpClient != nil {
			clientOpts = append(clientOpts, option.WithHTTPClient(o.httpClient))
		}

		client, err := core.NewClient(ctx, clientOpts...)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindPlatform,
				Message: "failed to create WeChat Pay client (auto-cert mode)",
				Err:     err,
			}
		}

		// Build notify handler using the auto-downloaded certificate visitor.
		// Note: NewRSANotifyHandler only fails if AES cipher init fails (malformed MchAPIv3Key),
		// which is effectively impossible after config validation ensures the field is non-empty.
		certVisitor := downloader.MgrInstance().GetCertificateVisitor(cfg.MchID)
		verifier := verifiers.NewSHA256WithRSAVerifier(certVisitor)
		handler, err := notify.NewRSANotifyHandler(cfg.MchAPIv3Key, verifier)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindPlatform,
				Message: "failed to create notify handler (auto-cert mode)",
				Err:     err,
			}
		}
		notifyHandler = handler

		return buildWechatPay(client, notifyHandler, cfg, o), nil
	}

	// Local-certificate mode: load platform certificate from config.
	var wechatPayCert *x509.Certificate
	if isPEMContent(cfg.PlatformCert) {
		cert, err := utils.LoadCertificate(cfg.PlatformCert)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load platform certificate from PEM content",
				Err:     err,
			}
		}
		wechatPayCert = cert
	} else {
		cert, err := utils.LoadCertificateWithPath(cfg.PlatformCert)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: fmt.Sprintf("failed to load platform certificate from file: %s", cfg.PlatformCert),
				Err:     err,
			}
		}
		wechatPayCert = cert
	}

	clientOpts = append(clientOpts,
		option.WithMerchantCredential(cfg.MchID, cfg.MchCertSerialNo, mchPrivateKey),
		option.WithWechatPayCertificate([]*x509.Certificate{wechatPayCert}),
	)

	// Set custom HTTP client if provided.
	if o.httpClient != nil {
		clientOpts = append(clientOpts, option.WithHTTPClient(o.httpClient))
	}

	client, err := core.NewClient(ctx, clientOpts...)
	if err != nil {
		return nil, &PayError{
			Kind:    ErrKindPlatform,
			Message: "failed to create WeChat Pay client (local-cert mode)",
			Err:     err,
		}
	}

	// Build notify handler using the local platform certificate.
	certMap := core.NewCertificateMapWithList([]*x509.Certificate{wechatPayCert})
	verifier := verifiers.NewSHA256WithRSAVerifier(certMap)
	handler, err := notify.NewRSANotifyHandler(cfg.MchAPIv3Key, verifier)
	if err != nil {
		return nil, &PayError{
			Kind:    ErrKindPlatform,
			Message: "failed to create notify handler (local-cert mode)",
			Err:     err,
		}
	}
	notifyHandler = handler

	return buildWechatPay(client, notifyHandler, cfg, o), nil
}

// buildWechatPay constructs a fully initialized wechatPay instance from the given
// client, notify handler, config, and options.
func buildWechatPay(client *core.Client, handler notifyParser, cfg WechatPayConfig, o *options) *wechatPay {
	return &wechatPay{
		client:        client,
		jsapiSvc:      &jsapi.JsapiApiService{Client: client},
		nativeSvc:     &native.NativeApiService{Client: client},
		h5Svc:         &h5.H5ApiService{Client: client},
		appSvc:        &app.AppApiService{Client: client},
		refundSvc:     &refunddomestic.RefundsApiService{Client: client},
		notifyHandler: handler,
		config:        cfg,
		opts:          o,
	}
}

// Compile-time check: *wechatPay implements PaymentProvider.
var _ PaymentProvider = (*wechatPay)(nil)

func mapWechatErrorKind(code string) ErrorKind {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "ORDERNOTEXIST", "RESOURCE_NOT_EXISTS":
		return ErrKindOrderNotFound
	case "ORDERPAID":
		return ErrKindOrderPaid
	case "ORDERCLOSED":
		return ErrKindOrderClosed
	case "NOTENOUGH", "ACCOUNT_NOT_ENOUGH", "BALANCE_NOT_ENOUGH":
		return ErrKindInsufficientBalance
	case "PARAM_ERROR", "INVALID_REQUEST":
		return ErrKindInvalidParam
	default:
		return ErrKindPlatform
	}
}

func wrapWechatError(err error, fallbackMsg string) error {
	if isNetworkError(err) {
		return &PayError{Kind: ErrKindNetwork, Message: fallbackMsg, Err: err}
	}

	var apiErr *core.APIError
	if errors.As(err, &apiErr) {
		message := apiErr.Message
		if message == "" {
			message = fallbackMsg
		}
		return &PayError{Kind: mapWechatErrorKind(apiErr.Code), Code: apiErr.Code, Message: message, Err: err}
	}

	return &PayError{Kind: ErrKindPlatform, Message: fallbackMsg, Err: err}
}

// CreateOrder creates a new payment order via WeChat Pay.
//
// It validates the request, constructs the appropriate SDK PrepayRequest based on
// the payment method, calls the corresponding WeChat Pay API, and maps the response
// to a unified CreateOrderResponse.
func (w *wechatPay) CreateOrder(ctx context.Context, req CreateOrderRequest) (*CreateOrderResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}

	switch req.PayMethod {
	case PayMethodJSAPI:
		sdkReq := jsapi.PrepayRequest{
			Appid:       core.String(w.config.AppID),
			Mchid:       core.String(w.config.MchID),
			Description: core.String(req.Description),
			OutTradeNo:  core.String(req.OutTradeNo),
			NotifyUrl:   core.String(req.NotifyURL),
			Amount:      &jsapi.Amount{Total: core.Int64(req.Amount)},
			Payer:       &jsapi.Payer{Openid: core.String(req.OpenID)},
		}
		if req.Attach != "" {
			sdkReq.Attach = core.String(req.Attach)
		}
		resp, _, err := w.jsapiSvc.PrepayWithRequestPayment(ctx, sdkReq)
		if err != nil {
			return nil, wrapWechatError(err, "wechat: JSAPI prepay failed")
		}
		return &CreateOrderResponse{
			JSAPIParams: map[string]string{
				"appId":     derefString(resp.Appid),
				"timeStamp": derefString(resp.TimeStamp),
				"nonceStr":  derefString(resp.NonceStr),
				"package":   derefString(resp.Package),
				"signType":  derefString(resp.SignType),
				"paySign":   derefString(resp.PaySign),
			},
		}, nil

	case PayMethodNative:
		sdkReq := native.PrepayRequest{
			Appid:       core.String(w.config.AppID),
			Mchid:       core.String(w.config.MchID),
			Description: core.String(req.Description),
			OutTradeNo:  core.String(req.OutTradeNo),
			NotifyUrl:   core.String(req.NotifyURL),
			Amount:      &native.Amount{Total: core.Int64(req.Amount)},
		}
		if req.Attach != "" {
			sdkReq.Attach = core.String(req.Attach)
		}
		resp, _, err := w.nativeSvc.Prepay(ctx, sdkReq)
		if err != nil {
			return nil, wrapWechatError(err, "wechat: Native prepay failed")
		}
		return &CreateOrderResponse{
			CodeURL: derefString(resp.CodeUrl),
		}, nil

	case PayMethodH5:
		sdkReq := h5.PrepayRequest{
			Appid:       core.String(w.config.AppID),
			Mchid:       core.String(w.config.MchID),
			Description: core.String(req.Description),
			OutTradeNo:  core.String(req.OutTradeNo),
			NotifyUrl:   core.String(req.NotifyURL),
			Amount:      &h5.Amount{Total: core.Int64(req.Amount)},
			SceneInfo: &h5.SceneInfo{
				PayerClientIp: core.String(req.ClientIP),
				H5Info:        &h5.H5Info{Type: core.String("Wap")},
			},
		}
		if req.Attach != "" {
			sdkReq.Attach = core.String(req.Attach)
		}
		resp, _, err := w.h5Svc.Prepay(ctx, sdkReq)
		if err != nil {
			return nil, wrapWechatError(err, "wechat: H5 prepay failed")
		}
		return &CreateOrderResponse{
			H5URL: derefString(resp.H5Url),
		}, nil

	case PayMethodApp:
		sdkReq := app.PrepayRequest{
			Appid:       core.String(w.config.AppID),
			Mchid:       core.String(w.config.MchID),
			Description: core.String(req.Description),
			OutTradeNo:  core.String(req.OutTradeNo),
			NotifyUrl:   core.String(req.NotifyURL),
			Amount:      &app.Amount{Total: core.Int64(req.Amount)},
		}
		if req.Attach != "" {
			sdkReq.Attach = core.String(req.Attach)
		}
		resp, _, err := w.appSvc.PrepayWithRequestPayment(ctx, sdkReq)
		if err != nil {
			return nil, wrapWechatError(err, "wechat: App prepay failed")
		}
		return &CreateOrderResponse{
			AppParams: map[string]string{
				"appId":     w.config.AppID,
				"partnerId": derefString(resp.PartnerId),
				"prepayId":  derefString(resp.PrepayId),
				"package":   derefString(resp.Package),
				"nonceStr":  derefString(resp.NonceStr),
				"timeStamp": derefString(resp.TimeStamp),
				"sign":      derefString(resp.Sign),
			},
		}, nil

	case PayMethodPC:
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "WeChat Pay does not support PC payment"}

	default:
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: fmt.Sprintf("unsupported payment method: %s", req.PayMethod)}
	}
}

// derefString safely dereferences a *string pointer, returning an empty string if nil.
func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// derefInt64 safely dereferences an *int64 pointer, returning 0 if nil.
func derefInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// mapTradeState maps a WeChat Pay trade state string to an OrderStatus.
func mapTradeState(state string) OrderStatus {
	switch state {
	case "SUCCESS":
		return OrderStatusPaid
	case "NOTPAY", "USERPAYING":
		return OrderStatusPending
	case "CLOSED", "PAYERROR", "REVOKED":
		return OrderStatusClosed
	case "REFUND":
		return OrderStatusRefunding
	default:
		return OrderStatusPending
	}
}

// QueryOrder queries the current status of an order by its merchant-side order number.
func (w *wechatPay) QueryOrder(ctx context.Context, outTradeNo string) (*OrderInfo, error) {
	if strings.TrimSpace(outTradeNo) == "" {
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}

	resp, _, err := w.jsapiSvc.QueryOrderByOutTradeNo(ctx, jsapi.QueryOrderByOutTradeNoRequest{
		OutTradeNo: core.String(outTradeNo),
		Mchid:      core.String(w.config.MchID),
	})
	if err != nil {
		return nil, wrapWechatError(err, "wechat: query order failed")
	}

	return w.buildOrderInfo(ctx, resp), nil
}

// buildOrderInfo maps a WeChat Pay Transaction response to an OrderInfo.
func (w *wechatPay) buildOrderInfo(ctx context.Context, resp *payments.Transaction) *OrderInfo {
	if resp == nil {
		return &OrderInfo{}
	}

	info := &OrderInfo{
		OutTradeNo:    derefString(resp.OutTradeNo),
		TransactionID: derefString(resp.TransactionId),
		Status:        mapTradeState(derefString(resp.TradeState)),
		Attach:        derefString(resp.Attach),
	}

	if resp.Amount != nil {
		info.Amount = derefInt64(resp.Amount.Total)
		info.PaidAmount = derefInt64(resp.Amount.PayerTotal)
	}

	if resp.Payer != nil {
		info.PayerOpenID = derefString(resp.Payer.Openid)
	}

	if resp.SuccessTime != nil && *resp.SuccessTime != "" {
		if t, err := time.Parse(time.RFC3339, *resp.SuccessTime); err == nil {
			info.PaidAt = t
		} else {
			w.opts.logger.Info(ctx, "wechat: failed to parse SuccessTime", "value", *resp.SuccessTime, "error", err)
		}
	}

	return info
}

// CloseOrder closes an unpaid order by its merchant-side order number.
func (w *wechatPay) CloseOrder(ctx context.Context, outTradeNo string) error {
	if strings.TrimSpace(outTradeNo) == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}

	_, err := w.jsapiSvc.CloseOrder(ctx, jsapi.CloseOrderRequest{
		OutTradeNo: core.String(outTradeNo),
		Mchid:      core.String(w.config.MchID),
	})
	if err != nil {
		return wrapWechatError(err, "wechat: close order failed")
	}
	return nil
}

// Refund initiates a refund for a previously paid order via WeChat Pay.
//
// It validates the request, constructs a refund CreateRequest with order and refund
// details, calls the WeChat Pay Refund API, and maps the response to a unified
// RefundResponse. WeChat Pay processes refunds asynchronously, so the returned
// status typically reflects the current processing state.
func (w *wechatPay) Refund(ctx context.Context, req RefundRequest) (*RefundResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}

	sdkReq := refunddomestic.CreateRequest{
		OutTradeNo:  core.String(req.OutTradeNo),
		OutRefundNo: core.String(req.OutRefundNo),
		Amount: &refunddomestic.AmountReq{
			Refund:   core.Int64(req.RefundAmount),
			Total:    core.Int64(req.TotalAmount),
			Currency: core.String("CNY"),
		},
	}
	if req.Reason != "" {
		sdkReq.Reason = core.String(req.Reason)
	}
	if req.NotifyURL != "" {
		sdkReq.NotifyUrl = core.String(req.NotifyURL)
	}

	resp, _, err := w.refundSvc.Create(ctx, sdkReq)
	if err != nil {
		return nil, wrapWechatError(err, "wechat: refund failed")
	}

	refundAmount := int64(0)
	if resp.Amount != nil {
		refundAmount = derefInt64(resp.Amount.Refund)
	}

	return &RefundResponse{
		OutTradeNo:   derefString(resp.OutTradeNo),
		OutRefundNo:  derefString(resp.OutRefundNo),
		RefundID:     derefString(resp.RefundId),
		RefundAmount: refundAmount,
		Status:       mapRefundStatus(resp.Status),
	}, nil
}

// QueryRefund queries the status of a refund by its merchant-side refund number.
//
// WeChat Pay's refund query API only requires the OutRefundNo; the outTradeNo
// parameter is accepted for interface compatibility but is not used.
func (w *wechatPay) QueryRefund(ctx context.Context, outTradeNo, outRefundNo string) (*RefundInfo, error) {
	if strings.TrimSpace(outRefundNo) == "" {
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "OutRefundNo is required"}
	}

	resp, _, err := w.refundSvc.QueryByOutRefundNo(ctx, refunddomestic.QueryByOutRefundNoRequest{
		OutRefundNo: core.String(outRefundNo),
	})
	if err != nil {
		return nil, wrapWechatError(err, "wechat: query refund failed")
	}

	info := &RefundInfo{
		OutTradeNo:  derefString(resp.OutTradeNo),
		OutRefundNo: derefString(resp.OutRefundNo),
		RefundID:    derefString(resp.RefundId),
		Status:      mapRefundStatus(resp.Status),
	}

	if resp.Amount != nil {
		info.RefundAmount = derefInt64(resp.Amount.Refund)
	}

	if resp.SuccessTime != nil {
		info.SuccessTime = *resp.SuccessTime
	}

	return info, nil
}

// mapRefundStatus maps a WeChat Pay refund status to a RefundStatus.
func mapRefundStatus(status *refunddomestic.Status) RefundStatus {
	if status == nil {
		return RefundStatusProcessing
	}
	switch *status {
	case refunddomestic.STATUS_SUCCESS:
		return RefundStatusSuccess
	case refunddomestic.STATUS_CLOSED:
		return RefundStatusClosed
	case refunddomestic.STATUS_PROCESSING:
		return RefundStatusProcessing
	case refunddomestic.STATUS_ABNORMAL:
		return RefundStatusAbnormal
	default:
		return RefundStatusProcessing
	}
}
