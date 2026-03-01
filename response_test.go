package payhub

import (
	"testing"
	"time"
)

func TestCreateOrderResponse_Fields(t *testing.T) {
	r := CreateOrderResponse{
		CodeURL:     "weixin://wxpay/bizpayurl?pr=abc123",
		QRCode:      "https://qr.alipay.com/bax00000",
		JSAPIParams: map[string]string{"appId": "wx123", "timeStamp": "1234567890"},
		H5URL:       "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb",
		PayURL:      "https://openapi.alipay.com/gateway.do?alipay_sdk=123",
		AppParams:   map[string]string{"appid": "wx123", "partnerid": "mch123"},
		OrderString: "alipay_sdk=alipay-sdk-java&app_id=2021000000",
	}

	if r.CodeURL != "weixin://wxpay/bizpayurl?pr=abc123" {
		t.Errorf("CodeURL = %q; want weixin://wxpay/bizpayurl?pr=abc123", r.CodeURL)
	}
	if r.QRCode != "https://qr.alipay.com/bax00000" {
		t.Errorf("QRCode = %q; want https://qr.alipay.com/bax00000", r.QRCode)
	}
	if r.JSAPIParams["appId"] != "wx123" {
		t.Errorf("JSAPIParams[appId] = %q; want wx123", r.JSAPIParams["appId"])
	}
	if r.H5URL != "https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb" {
		t.Errorf("H5URL = %q; want correct URL", r.H5URL)
	}
	if r.PayURL != "https://openapi.alipay.com/gateway.do?alipay_sdk=123" {
		t.Errorf("PayURL = %q; want correct URL", r.PayURL)
	}
	if r.AppParams["partnerid"] != "mch123" {
		t.Errorf("AppParams[partnerid] = %q; want mch123", r.AppParams["partnerid"])
	}
	if r.OrderString != "alipay_sdk=alipay-sdk-java&app_id=2021000000" {
		t.Errorf("OrderString = %q; want correct string", r.OrderString)
	}
}

func TestOrderInfo_Fields(t *testing.T) {
	now := time.Now()
	info := OrderInfo{
		OutTradeNo:    "order001",
		TransactionID: "tx_12345",
		Status:        OrderStatusPaid,
		Amount:        1000,
		PaidAmount:    999,
		PayerOpenID:   "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o",
		PaidAt:        now,
		Attach:        "extra_data",
	}

	if info.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo = %q; want order001", info.OutTradeNo)
	}
	if info.TransactionID != "tx_12345" {
		t.Errorf("TransactionID = %q; want tx_12345", info.TransactionID)
	}
	if info.Status != OrderStatusPaid {
		t.Errorf("Status = %v; want OrderStatusPaid", info.Status)
	}
	if info.Amount != 1000 {
		t.Errorf("Amount = %d; want 1000", info.Amount)
	}
	if info.PaidAmount != 999 {
		t.Errorf("PaidAmount = %d; want 999", info.PaidAmount)
	}
	if info.PayerOpenID != "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o" {
		t.Errorf("PayerOpenID = %q; want correct value", info.PayerOpenID)
	}
	if !info.PaidAt.Equal(now) {
		t.Errorf("PaidAt = %v; want %v", info.PaidAt, now)
	}
	if info.Attach != "extra_data" {
		t.Errorf("Attach = %q; want extra_data", info.Attach)
	}
}

func TestRefundResponse_Fields(t *testing.T) {
	r := RefundResponse{
		OutTradeNo:   "order001",
		OutRefundNo:  "refund001",
		RefundID:     "rf_12345",
		RefundAmount: 500,
		Status:       RefundStatusProcessing,
	}

	if r.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo = %q; want order001", r.OutTradeNo)
	}
	if r.OutRefundNo != "refund001" {
		t.Errorf("OutRefundNo = %q; want refund001", r.OutRefundNo)
	}
	if r.RefundID != "rf_12345" {
		t.Errorf("RefundID = %q; want rf_12345", r.RefundID)
	}
	if r.RefundAmount != 500 {
		t.Errorf("RefundAmount = %d; want 500", r.RefundAmount)
	}
	if r.Status != RefundStatusProcessing {
		t.Errorf("Status = %v; want RefundStatusProcessing", r.Status)
	}
}

func TestRefundInfo_Fields(t *testing.T) {
	now := time.Now()
	info := RefundInfo{
		OutTradeNo:   "order001",
		OutRefundNo:  "refund001",
		RefundID:     "rf_12345",
		RefundAmount: 500,
		Status:       RefundStatusSuccess,
		SuccessTime:  now,
	}

	if info.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo = %q; want order001", info.OutTradeNo)
	}
	if info.OutRefundNo != "refund001" {
		t.Errorf("OutRefundNo = %q; want refund001", info.OutRefundNo)
	}
	if info.RefundID != "rf_12345" {
		t.Errorf("RefundID = %q; want rf_12345", info.RefundID)
	}
	if info.RefundAmount != 500 {
		t.Errorf("RefundAmount = %d; want 500", info.RefundAmount)
	}
	if info.Status != RefundStatusSuccess {
		t.Errorf("Status = %v; want RefundStatusSuccess", info.Status)
	}
	if !info.SuccessTime.Equal(now) {
		t.Errorf("SuccessTime = %v; want %v", info.SuccessTime, now)
	}
}

func TestNotifyResult_Fields(t *testing.T) {
	now := time.Now()
	n := NotifyResult{
		OutTradeNo:    "order001",
		TransactionID: "tx_12345",
		Status:        OrderStatusPaid,
		Amount:        1000,
		PaidAmount:    999,
		PayerOpenID:   "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o",
		PaidAt:        now,
		Attach:        "callback_data",
	}

	if n.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo = %q; want order001", n.OutTradeNo)
	}
	if n.TransactionID != "tx_12345" {
		t.Errorf("TransactionID = %q; want tx_12345", n.TransactionID)
	}
	if n.Status != OrderStatusPaid {
		t.Errorf("Status = %v; want OrderStatusPaid", n.Status)
	}
	if n.Amount != 1000 {
		t.Errorf("Amount = %d; want 1000", n.Amount)
	}
	if n.PaidAmount != 999 {
		t.Errorf("PaidAmount = %d; want 999", n.PaidAmount)
	}
	if n.PayerOpenID != "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o" {
		t.Errorf("PayerOpenID = %q; want correct value", n.PayerOpenID)
	}
	if !n.PaidAt.Equal(now) {
		t.Errorf("PaidAt = %v; want %v", n.PaidAt, now)
	}
	if n.Attach != "callback_data" {
		t.Errorf("Attach = %q; want callback_data", n.Attach)
	}
}

func TestRefundNotifyResult_Fields(t *testing.T) {
	now := time.Now()
	n := RefundNotifyResult{
		OutTradeNo:   "order001",
		OutRefundNo:  "refund001",
		RefundID:     "rf_12345",
		RefundAmount: 500,
		Status:       RefundStatusSuccess,
		SuccessTime:  now,
	}

	if n.OutTradeNo != "order001" {
		t.Errorf("OutTradeNo = %q; want order001", n.OutTradeNo)
	}
	if n.OutRefundNo != "refund001" {
		t.Errorf("OutRefundNo = %q; want refund001", n.OutRefundNo)
	}
	if n.RefundID != "rf_12345" {
		t.Errorf("RefundID = %q; want rf_12345", n.RefundID)
	}
	if n.RefundAmount != 500 {
		t.Errorf("RefundAmount = %d; want 500", n.RefundAmount)
	}
	if n.Status != RefundStatusSuccess {
		t.Errorf("Status = %v; want RefundStatusSuccess", n.Status)
	}
	if !n.SuccessTime.Equal(now) {
		t.Errorf("SuccessTime = %v; want %v", n.SuccessTime, now)
	}
}
