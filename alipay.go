package payhub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/smartwalle/alipay/v3"
)

var (
	shanghaiOnce sync.Once
	shanghaiLoc  *time.Location
)

// getShanghaiLocation returns the Asia/Shanghai *time.Location, loading it once.
// Falls back to a fixed UTC+8 zone if tzdata is unavailable.
func getShanghaiLocation() *time.Location {
	shanghaiOnce.Do(func() {
		loc, err := time.LoadLocation("Asia/Shanghai")
		if err != nil {
			loc = time.FixedZone("Asia/Shanghai", 8*60*60)
		}
		shanghaiLoc = loc
	})
	return shanghaiLoc
}

// Compile-time interface check.
var _ PaymentProvider = (*alipayProvider)(nil)

// alipayProvider implements PaymentProvider for Alipay.
type alipayProvider struct {
	client *alipay.Client
	config AlipayConfig
	opts   *options
}

// NewAlipay creates a new Alipay PaymentProvider.
//
// It validates the configuration, loads the application private key, initializes
// the Alipay SDK client, and loads certificates or the public key according to
// the configured verification mode.
func NewAlipay(cfg AlipayConfig, opts ...Option) (PaymentProvider, error) {
	// 1. Validate config.
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	o := applyOptions(opts)

	// 2. Read private key: if PEM content use directly, otherwise read file.
	privateKeyStr := cfg.PrivateKey
	if !isPEMContent(cfg.PrivateKey) {
		data, err := os.ReadFile(cfg.PrivateKey)
		if err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: fmt.Sprintf("failed to read private key file: %s", cfg.PrivateKey),
				Err:     err,
			}
		}
		privateKeyStr = strings.TrimSpace(string(data))
	}

	// 3. Build alipay.New option funcs.
	var alipayOpts []alipay.OptionFunc
	if o.httpClient != nil {
		alipayOpts = append(alipayOpts, alipay.WithHTTPClient(o.httpClient))
	}

	// 4. Create alipay client.
	client, err := alipay.New(cfg.AppID, privateKeyStr, cfg.IsProduction, alipayOpts...)
	if err != nil {
		return nil, &PayError{
			Kind:    ErrKindPlatform,
			Message: "failed to create Alipay client",
			Err:     err,
		}
	}

	// 5. Load certificates or public key.
	hasCert := cfg.AppCertPublicKey != "" && cfg.AlipayCertPublicKey != "" && cfg.AlipayRootCert != ""
	if hasCert {
		// Certificate mode: load all three certificates.
		if err := loadAlipayAppCert(client, cfg.AppCertPublicKey); err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load app public key certificate",
				Err:     err,
			}
		}
		if err := loadAlipayCertPublicKey(client, cfg.AlipayCertPublicKey); err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load Alipay public key certificate",
				Err:     err,
			}
		}
		if err := loadAlipayRootCert(client, cfg.AlipayRootCert); err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load Alipay root certificate",
				Err:     err,
			}
		}
	} else if cfg.AlipayPublicKey != "" {
		// Public key mode.
		if err := client.LoadAliPayPublicKey(cfg.AlipayPublicKey); err != nil {
			return nil, &PayError{
				Kind:    ErrKindInvalidParam,
				Message: "failed to load Alipay public key",
				Err:     err,
			}
		}
	}

	return &alipayProvider{
		client: client,
		config: cfg,
		opts:   o,
	}, nil
}

// loadAlipayAppCert loads the app public key certificate from PEM content or file path.
func loadAlipayAppCert(client *alipay.Client, certOrPath string) error {
	if isPEMContent(certOrPath) {
		return client.LoadAppCertPublicKey(certOrPath)
	}
	return client.LoadAppCertPublicKeyFromFile(certOrPath)
}

// loadAlipayCertPublicKey loads the Alipay public key certificate from PEM content or file path.
// Note: the SDK method uses lowercase 'p' in "alipay" (LoadAlipayCertPublicKey).
func loadAlipayCertPublicKey(client *alipay.Client, certOrPath string) error {
	if isPEMContent(certOrPath) {
		return client.LoadAlipayCertPublicKey(certOrPath)
	}
	return client.LoadAlipayCertPublicKeyFromFile(certOrPath)
}

// loadAlipayRootCert loads the Alipay root certificate from PEM content or file path.
// Note: the SDK method uses uppercase 'P' in "AliPay" (LoadAliPayRootCert).
func loadAlipayRootCert(client *alipay.Client, certOrPath string) error {
	if isPEMContent(certOrPath) {
		return client.LoadAliPayRootCert(certOrPath)
	}
	return client.LoadAliPayRootCertFromFile(certOrPath)
}

// wrapAlipayError converts an error from the Alipay SDK into a *PayError.
// If the underlying error is an *alipay.Error, the sub-code and sub-message are
// extracted (more specific business error), with the original error wrapped for debugging.
func (a *alipayProvider) wrapAlipayError(err error, fallbackMsg string) error {
	if isNetworkError(err) {
		return &PayError{Kind: ErrKindNetwork, Message: fallbackMsg, Err: err}
	}

	var alipayErr *alipay.Error
	if errors.As(err, &alipayErr) {
		code := alipayErr.SubCode
		if code == "" {
			code = string(alipayErr.Code)
		}

		message := alipayErr.SubMsg
		if message == "" {
			if alipayErr.Msg != "" {
				message = alipayErr.Msg
			} else {
				message = fallbackMsg
			}
		}

		return &PayError{Kind: mapAlipayErrorKind(code), Code: code, Message: message, Err: err}
	}
	return &PayError{Kind: ErrKindPlatform, Message: fallbackMsg, Err: err}
}

// CreateOrder creates a payment order via the Alipay API.
// It dispatches to the appropriate Alipay trade API based on the requested PayMethod.
func (a *alipayProvider) CreateOrder(ctx context.Context, req CreateOrderRequest) (*CreateOrderResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}

	totalAmount := CentsToYuan(req.Amount)

	switch req.PayMethod {
	case PayMethodNative:
		param := alipay.TradePreCreate{}
		param.Subject = req.Description
		param.OutTradeNo = req.OutTradeNo
		param.TotalAmount = totalAmount
		param.NotifyURL = req.NotifyURL
		param.ProductCode = "FACE_TO_FACE_PAYMENT"
		param.PassbackParams = req.Attach

		rsp, err := a.client.TradePreCreate(ctx, param)
		if err != nil {
			return nil, a.wrapAlipayError(err, "alipay: precreate failed")
		}
		if !rsp.IsSuccess() {
			return nil, alipayRspError(string(rsp.Code), rsp.SubCode, rsp.Msg, rsp.SubMsg)
		}
		return &CreateOrderResponse{QRCode: rsp.QRCode}, nil

	case PayMethodH5:
		param := alipay.TradeWapPay{}
		param.Subject = req.Description
		param.OutTradeNo = req.OutTradeNo
		param.TotalAmount = totalAmount
		param.NotifyURL = req.NotifyURL
		param.ReturnURL = req.ReturnURL
		param.ProductCode = "QUICK_WAP_WAY"
		param.PassbackParams = req.Attach

		u, err := a.client.TradeWapPay(param)
		if err != nil {
			return nil, a.wrapAlipayError(err, "alipay: wap pay failed")
		}
		return &CreateOrderResponse{PayURL: u.String()}, nil

	case PayMethodPC:
		param := alipay.TradePagePay{}
		param.Subject = req.Description
		param.OutTradeNo = req.OutTradeNo
		param.TotalAmount = totalAmount
		param.NotifyURL = req.NotifyURL
		param.ReturnURL = req.ReturnURL
		param.ProductCode = "FAST_INSTANT_TRADE_PAY"
		param.PassbackParams = req.Attach

		u, err := a.client.TradePagePay(param)
		if err != nil {
			return nil, a.wrapAlipayError(err, "alipay: page pay failed")
		}
		return &CreateOrderResponse{PayURL: u.String()}, nil

	case PayMethodApp:
		param := alipay.TradeAppPay{}
		param.Subject = req.Description
		param.OutTradeNo = req.OutTradeNo
		param.TotalAmount = totalAmount
		param.NotifyURL = req.NotifyURL
		param.ProductCode = "QUICK_MSECURITY_PAY"
		param.PassbackParams = req.Attach

		str, err := a.client.TradeAppPay(param)
		if err != nil {
			return nil, a.wrapAlipayError(err, "alipay: app pay failed")
		}
		return &CreateOrderResponse{OrderString: str}, nil

	case PayMethodJSAPI:
		return nil, &PayError{
			Kind:    ErrKindInvalidParam,
			Message: "alipay: JSAPI payment is not supported",
		}

	default:
		return nil, &PayError{
			Kind:    ErrKindInvalidParam,
			Message: fmt.Sprintf("alipay: unsupported payment method: %s", req.PayMethod),
		}
	}
}

// mapAlipayTradeStatus maps an Alipay TradeStatus to an OrderStatus.
func mapAlipayTradeStatus(status alipay.TradeStatus) OrderStatus {
	switch status {
	case alipay.TradeStatusWaitBuyerPay:
		return OrderStatusPending
	case alipay.TradeStatusSuccess:
		return OrderStatusPaid
	case alipay.TradeStatusFinished:
		return OrderStatusPaid
	case alipay.TradeStatusClosed:
		return OrderStatusClosed
	default:
		return OrderStatusPending
	}
}

func mapAlipayErrorKind(code string) ErrorKind {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "20000":
		return ErrKindNetwork
	case "ACQ.TRADE_NOT_EXIST":
		return ErrKindOrderNotFound
	case "ACQ.TRADE_HAS_SUCCESS":
		return ErrKindOrderPaid
	case "ACQ.TRADE_CLOSED", "ACQ.TRADE_STATUS_ERROR":
		return ErrKindOrderClosed
	case "ACQ.SELLER_BALANCE_NOT_ENOUGH", "ACQ.BUYER_BALANCE_NOT_ENOUGH", "ACQ.ACCOUNT_BALANCE_NOT_ENOUGH":
		return ErrKindInsufficientBalance
	case "40001", "40002", "ILLEGAL_ARGUMENT", "INVALID_PARAMETER":
		return ErrKindInvalidParam
	default:
		return ErrKindPlatform
	}
}

// alipayRspError creates a *PayError from an Alipay response that indicates failure.
// Code is set to subCode (specific business error like "ACQ.TRADE_NOT_EXIST"),
// Message to subMsg, and the primary code/msg are preserved in Err for debugging.
func alipayRspError(code, subCode, msg, subMsg string) error {
	errCode := subCode
	if errCode == "" {
		errCode = code
	}

	errMsg := subMsg
	if errMsg == "" {
		errMsg = msg
	}

	return &PayError{
		Kind:    mapAlipayErrorKind(errCode),
		Code:    errCode,
		Message: errMsg,
		Err:     fmt.Errorf("%s: %s", code, msg),
	}
}

// QueryOrder queries the status of an existing Alipay order.
func (a *alipayProvider) QueryOrder(ctx context.Context, outTradeNo string) (*OrderInfo, error) {
	if strings.TrimSpace(outTradeNo) == "" {
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}

	rsp, err := a.client.TradeQuery(ctx, alipay.TradeQuery{OutTradeNo: outTradeNo})
	if err != nil {
		return nil, a.wrapAlipayError(err, "alipay: trade query failed")
	}
	if !rsp.IsSuccess() {
		return nil, alipayRspError(string(rsp.Code), rsp.SubCode, rsp.Msg, rsp.SubMsg)
	}

	totalAmount, err := YuanToCents(rsp.TotalAmount)
	if err != nil {
		return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid total_amount %q", rsp.TotalAmount), Err: err}
	}

	var paidAmount int64
	if rsp.BuyerPayAmount != "" {
		paidAmount, err = YuanToCents(rsp.BuyerPayAmount)
		if err != nil {
			return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid buyer_pay_amount %q", rsp.BuyerPayAmount), Err: err}
		}
	}

	var paidAt time.Time
	if rsp.SendPayDate != "" {
		paidAt, err = time.ParseInLocation("2006-01-02 15:04:05", rsp.SendPayDate, getShanghaiLocation())
		if err != nil {
			return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid send_pay_date %q", rsp.SendPayDate), Err: err}
		}
	}

	return &OrderInfo{
		OutTradeNo:    rsp.OutTradeNo,
		TransactionID: rsp.TradeNo,
		Status:        mapAlipayTradeStatus(rsp.TradeStatus),
		Amount:        totalAmount,
		PaidAmount:    paidAmount,
		PayerOpenID:   rsp.BuyerOpenId,
		PaidAt:        paidAt,
		Attach:        rsp.PassbackParams,
	}, nil
}

// CloseOrder closes an existing Alipay order.
func (a *alipayProvider) CloseOrder(ctx context.Context, outTradeNo string) error {
	if strings.TrimSpace(outTradeNo) == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}

	rsp, err := a.client.TradeClose(ctx, alipay.TradeClose{OutTradeNo: outTradeNo})
	if err != nil {
		return a.wrapAlipayError(err, "alipay: trade close failed")
	}
	if !rsp.IsSuccess() {
		return alipayRspError(string(rsp.Code), rsp.SubCode, rsp.Msg, rsp.SubMsg)
	}
	return nil
}

// Refund initiates a refund for an existing Alipay order.
// Alipay refunds are synchronous — the result is final when this method returns.
func (a *alipayProvider) Refund(ctx context.Context, req RefundRequest) (*RefundResponse, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}

	param := alipay.TradeRefund{}
	param.OutTradeNo = req.OutTradeNo
	param.RefundAmount = CentsToYuan(req.RefundAmount)
	param.OutRequestNo = req.OutRefundNo
	param.RefundReason = req.Reason

	rsp, err := a.client.TradeRefund(ctx, param)
	if err != nil {
		return nil, a.wrapAlipayError(err, "alipay: trade refund failed")
	}
	if !rsp.IsSuccess() {
		return nil, alipayRspError(string(rsp.Code), rsp.SubCode, rsp.Msg, rsp.SubMsg)
	}

	if rsp.FundChange != "Y" {
		return nil, &PayError{Kind: ErrKindRefundFailed, Message: fmt.Sprintf("alipay: refund not confirmed for %s: FundChange=%q", req.OutTradeNo, rsp.FundChange)}
	}

	refundAmount, err := YuanToCents(rsp.RefundFee)
	if err != nil {
		return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid refund_fee %q", rsp.RefundFee), Err: err}
	}

	return &RefundResponse{
		OutTradeNo:   rsp.OutTradeNo,
		OutRefundNo:  req.OutRefundNo,
		RefundID:     rsp.TradeNo,
		RefundAmount: refundAmount,
		Status:       RefundStatusSuccess,
	}, nil
}

// QueryRefund queries the status of a refund for an Alipay order.
func (a *alipayProvider) QueryRefund(ctx context.Context, outTradeNo, outRefundNo string) (*RefundInfo, error) {
	if strings.TrimSpace(outTradeNo) == "" {
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "OutTradeNo is required"}
	}
	if strings.TrimSpace(outRefundNo) == "" {
		return nil, &PayError{Kind: ErrKindInvalidParam, Message: "OutRefundNo is required"}
	}

	param := alipay.TradeFastPayRefundQuery{}
	param.OutTradeNo = outTradeNo
	param.OutRequestNo = outRefundNo

	rsp, err := a.client.TradeFastPayRefundQuery(ctx, param)
	if err != nil {
		return nil, a.wrapAlipayError(err, "alipay: refund query failed")
	}
	if !rsp.IsSuccess() {
		return nil, alipayRspError(string(rsp.Code), rsp.SubCode, rsp.Msg, rsp.SubMsg)
	}

	if rsp.RefundStatus != "REFUND_SUCCESS" {
		return nil, &PayError{Kind: ErrKindRefundFailed, Message: fmt.Sprintf("alipay: refund not successful for %s/%s (status=%q)", outTradeNo, outRefundNo, rsp.RefundStatus)}
	}

	refundAmount, err := YuanToCents(rsp.RefundAmount)
	if err != nil {
		return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid refund_amount %q", rsp.RefundAmount), Err: err}
	}

	var successTime time.Time
	if rsp.GMTRefundPay != "" {
		successTime, err = time.ParseInLocation("2006-01-02 15:04:05", rsp.GMTRefundPay, getShanghaiLocation())
		if err != nil {
			return nil, &PayError{Kind: ErrKindPlatform, Message: fmt.Sprintf("alipay: invalid gmt_refund_pay %q", rsp.GMTRefundPay), Err: err}
		}
	}

	return &RefundInfo{
		OutTradeNo:   rsp.OutTradeNo,
		OutRefundNo:  rsp.OutRequestNo,
		RefundID:     rsp.TradeNo,
		RefundAmount: refundAmount,
		Status:       RefundStatusSuccess,
		SuccessTime:  successTime,
	}, nil
}
