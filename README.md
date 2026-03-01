# PayHub

统一支付集成库，封装微信支付和支付宝的下单、查询、退款、异步通知处理能力。

## 特性

- **统一接口** — 微信支付和支付宝共用 `PaymentProvider` 接口，切换支付渠道无需改动业务代码
- **多种支付方式** — 支持 JSAPI、Native（扫码）、H5、App、PC 等主流支付方式
- **金额安全** — 金额统一使用 `int64` 分为单位，全程无浮点运算，提供 `CentsToYuan` / `YuanToCents` 互转工具（`YuanToCents` 仅接受非负金额）
- **结构化错误** — `PayError` 支持 `errors.Is` / `errors.As`，内置哨兵错误便于精确判断
- **灵活配置** — 微信支付支持自动证书和本地证书两种模式；支付宝支持证书模式和公钥模式
- **可选日志与 HTTP 客户端** — 通过 `WithLogger` / `WithHTTPClient` functional options 注入
- **异步通知** — 返回标准 `http.Handler`，可直接用于 `http.Handle` 或通过 `gin.WrapH` 接入 Gin

## 安装

```bash
go get github.com/simp-lee/payhub
```

要求 Go 1.21+。

## 支付方式支持矩阵

| 支付方式 | 微信支付 | 支付宝 |
|---------|---------|--------|
| JSAPI   | ✅      | ❌     |
| Native  | ✅      | ✅     |
| H5      | ✅      | ✅     |
| App     | ✅      | ✅     |
| PC      | ❌      | ✅     |

## 快速开始

### 初始化微信支付

```go
provider, err := payhub.NewWechatPay(payhub.WechatPayConfig{
    AppID:           "wx1234567890",
    MchID:           "1234567890",
    MchCertSerialNo: "SERIAL_NUMBER",
    MchAPIv3Key:     "your-apiv3-key",
    PrivateKey:      "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----", // PEM 内容或文件路径
})
if err != nil {
    log.Fatal(err)
}
```

### 初始化支付宝

```go
// 证书模式
provider, err := payhub.NewAlipay(payhub.AlipayConfig{
    AppID:               "2021000000000001",
    PrivateKey:          "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
    IsProduction:        true,
    AppCertPublicKey:    "/path/to/appCertPublicKey.crt",    // PEM 内容或文件路径
    AlipayCertPublicKey: "/path/to/alipayCertPublicKey.crt", // PEM 内容或文件路径
    AlipayRootCert:      "/path/to/alipayRootCert.crt",      // PEM 内容或文件路径
})
if err != nil {
    log.Fatal(err)
}
```

```go
// 公钥模式
provider, err := payhub.NewAlipay(payhub.AlipayConfig{
    AppID:           "2021000000000001",
    PrivateKey:      "MIIEvQIBADANBgkqhki...", // PEM 内容或 Base64 裸串
    IsProduction:    true,
    AlipayPublicKey: "MIIBIjANBgkqhki...",     // PEM 内容或 Base64 裸串
})
if err != nil {
    log.Fatal(err)
}
```

### 使用 Options

```go
provider, err := payhub.NewWechatPay(cfg,
    payhub.WithLogger(myLogger),        // 自定义日志（需实现 payhub.Logger 接口）
    payhub.WithHTTPClient(myHTTPClient), // 自定义 HTTP 客户端
)
```

`Logger` 接口定义：

```go
type Logger interface {
    Info(ctx context.Context, msg string, keysAndValues ...interface{})
    Error(ctx context.Context, msg string, keysAndValues ...interface{})
}
```

## 下单

```go
resp, err := provider.CreateOrder(ctx, payhub.CreateOrderRequest{
    OutTradeNo:  "ORDER_20260228001",
    Amount:      9900, // 99.00 元，单位：分
    Description: "商品描述",
    PayMethod:   payhub.PayMethodNative,
    NotifyURL:   "https://example.com/pay/notify",
})
if err != nil {
    log.Fatal(err)
}

// 微信 Native 支付返回 CodeURL
fmt.Println("CodeURL:", resp.CodeURL)

// 支付宝 Native 支付返回 QRCode
fmt.Println("QRCode:", resp.QRCode)
```

### JSAPI 支付（微信）

```go
resp, err := provider.CreateOrder(ctx, payhub.CreateOrderRequest{
    OutTradeNo:  "ORDER_20260228002",
    Amount:      100, // 1.00 元
    Description: "JSAPI 支付测试",
    PayMethod:   payhub.PayMethodJSAPI,
    NotifyURL:   "https://example.com/pay/notify",
    OpenID:      "oUpF8uMuAJO_M2pxb1Q9zNjWeS6o", // JSAPI 必填
})
// resp.JSAPIParams 包含前端调起支付所需的参数
```

### H5 支付

```go
resp, err := provider.CreateOrder(ctx, payhub.CreateOrderRequest{
    OutTradeNo:  "ORDER_20260228003",
    Amount:      5000,
    Description: "H5 支付",
    PayMethod:   payhub.PayMethodH5,
    NotifyURL:   "https://example.com/pay/notify",
    ClientIP:    "203.0.113.1", // H5 必填
    ReturnURL:   "https://example.com/return",
})
// 微信：resp.H5URL 用于重定向用户完成支付
// 支付宝：resp.PayURL 用于重定向用户完成支付
```

### App 支付

```go
resp, err := provider.CreateOrder(ctx, payhub.CreateOrderRequest{
    OutTradeNo:  "ORDER_20260228004",
    Amount:      19900,
    Description: "App 支付",
    PayMethod:   payhub.PayMethodApp,
    NotifyURL:   "https://example.com/pay/notify",
})
// 微信：resp.AppParams 传给客户端 SDK
// 支付宝：resp.OrderString 传给客户端 SDK
```

### PC 支付（支付宝）

```go
resp, err := provider.CreateOrder(ctx, payhub.CreateOrderRequest{
    OutTradeNo:  "ORDER_20260228005",
    Amount:      29900,
    Description: "PC 网页支付",
    PayMethod:   payhub.PayMethodPC,
    NotifyURL:   "https://example.com/pay/notify",
    ReturnURL:   "https://example.com/return",
})
// resp.PayURL 用于重定向用户到支付宝收银台
```

## 查询订单

```go
info, err := provider.QueryOrder(ctx, "ORDER_20260228001")
if err != nil {
    log.Fatal(err)
}

fmt.Printf("状态: %s, 金额: %s 元\n", info.Status, payhub.CentsToYuan(info.Amount))

if info.Status == payhub.OrderStatusPaid {
    fmt.Printf("支付时间: %s, 交易号: %s\n", info.PaidAt, info.TransactionID)
}
```

## 关闭订单

```go
err := provider.CloseOrder(ctx, "ORDER_20260228001")
if err != nil {
    log.Fatal(err)
}
```

## 退款

```go
refundResp, err := provider.Refund(ctx, payhub.RefundRequest{
    OutTradeNo:   "ORDER_20260228001",
    OutRefundNo:  "REFUND_20260228001",
    RefundAmount: 5000, // 退款 50.00 元
    TotalAmount:  9900, // 原订单 99.00 元
    Reason:       "用户申请退款",
    NotifyURL:    "https://example.com/refund/notify", // 可选
})
if err != nil {
    log.Fatal(err)
}

// 微信退款为异步处理，状态为 Processing；支付宝退款同步返回最终状态
fmt.Printf("退款状态: %s\n", refundResp.Status)
```

## 查询退款

```go
refundInfo, err := provider.QueryRefund(ctx, "ORDER_20260228001", "REFUND_20260228001")
if err != nil {
    log.Fatal(err)
}
fmt.Printf("退款状态: %s, 金额: %s 元\n", refundInfo.Status, payhub.CentsToYuan(refundInfo.RefundAmount))
if !refundInfo.SuccessTime.IsZero() {
    fmt.Printf("退款成功时间: %s\n", refundInfo.SuccessTime)
}
```

## 异步通知处理

`PaymentNotifyHandler` 和 `RefundNotifyHandler` 返回标准 `http.Handler`，自动完成签名验证、参数解析和平台应答。

### 标准 `net/http`

```go
mux := http.NewServeMux()

mux.Handle("/pay/notify", provider.PaymentNotifyHandler(
    func(ctx context.Context, result *payhub.NotifyResult) error {
        log.Printf("支付通知: 订单=%s 状态=%s 金额=%d", result.OutTradeNo, result.Status, result.Amount)
        // 在此处理业务逻辑（更新订单状态等）
        // 返回 error 时框架自动向平台回复失败应答
        return nil
    },
))

mux.Handle("/refund/notify", provider.RefundNotifyHandler(
    func(ctx context.Context, result *payhub.RefundNotifyResult) error {
        log.Printf("退款通知: 退款单=%s 状态=%s", result.OutRefundNo, result.Status)
        return nil
    },
))

http.ListenAndServe(":8080", mux)
```

### Gin 框架

```go
r := gin.Default()

r.POST("/pay/notify", gin.WrapH(provider.PaymentNotifyHandler(
    func(ctx context.Context, result *payhub.NotifyResult) error {
        log.Printf("支付通知: 订单=%s 状态=%s", result.OutTradeNo, result.Status)
        return nil
    },
)))

r.POST("/refund/notify", gin.WrapH(provider.RefundNotifyHandler(
    func(ctx context.Context, result *payhub.RefundNotifyResult) error {
        log.Printf("退款通知: 退款单=%s 状态=%s", result.OutRefundNo, result.Status)
        return nil
    },
)))
```

## 配置说明

### 微信支付

微信支付支持两种证书验签模式：

| 模式 | 说明 | 条件 |
|------|------|------|
| **自动证书**（默认） | SDK 自动从微信平台下载并管理平台证书 | `PlatformCert` 为空 |
| **本地证书** | 手动提供平台证书文件/内容 | `PlatformCert` 非空 |

> 所有证书和密钥字段均自动识别格式：以 `-----BEGIN` 开头视为 PEM 内容，否则视为文件路径。

```go
// 自动证书模式（推荐）
cfg := payhub.WechatPayConfig{
    AppID:           "wx1234567890",
    MchID:           "1234567890",
    MchCertSerialNo: "SERIAL_NUMBER",
    MchAPIv3Key:     "your-apiv3-key",
    PrivateKey:      "/path/to/merchant_private_key.pem",
    // PlatformCert 留空，SDK 自动管理
}

// 本地证书模式
cfg := payhub.WechatPayConfig{
    AppID:           "wx1234567890",
    MchID:           "1234567890",
    MchCertSerialNo: "SERIAL_NUMBER",
    MchAPIv3Key:     "your-apiv3-key",
    PrivateKey:      "/path/to/merchant_private_key.pem",
    PlatformCert:    "/path/to/wechatpay_platform_cert.pem",
}
```

> 私钥必须为 PKCS8 格式（`-----BEGIN PRIVATE KEY-----`）。如果使用 PKCS1 格式（`-----BEGIN RSA PRIVATE KEY-----`），初始化时会返回明确的错误提示。

### 支付宝

支付宝支持两种签名验签模式（互斥）：

| 模式 | 说明 | 必填字段 |
|------|------|---------|
| **证书模式** | 使用三方证书验签 | `AppCertPublicKey` + `AlipayCertPublicKey` + `AlipayRootCert` |
| **公钥模式** | 使用支付宝公钥验签 | `AlipayPublicKey` |

```go
// 证书模式
cfg := payhub.AlipayConfig{
    AppID:               "2021000000000001",
    PrivateKey:          "/path/to/app_private_key.pem",
    IsProduction:        true,
    AppCertPublicKey:    "/path/to/appCertPublicKey.crt",
    AlipayCertPublicKey: "/path/to/alipayCertPublicKey.crt",
    AlipayRootCert:      "/path/to/alipayRootCert.crt",
}

// 公钥模式
cfg := payhub.AlipayConfig{
    AppID:           "2021000000000001",
    PrivateKey:      "MIIEvQIBADANBgkqhki...",
    IsProduction:    true,
    AlipayPublicKey: "MIIBIjANBgkqhki...",
}
```

## 金额处理

所有金额字段均使用 `int64` 类型，单位为**分**，全程无浮点运算。

```go
// 分 → 元（字符串）
yuan := payhub.CentsToYuan(9900)   // "99.00"
yuan = payhub.CentsToYuan(1)       // "0.01"
yuan = payhub.CentsToYuan(-500)    // "-5.00"

// 元（字符串）→ 分（仅接受非负金额字符串）
cents, err := payhub.YuanToCents("99.00") // 9900, nil
if err != nil {
    log.Fatal(err)
}
cents, err = payhub.YuanToCents("1.5")    // 150, nil
if err != nil {
    log.Fatal(err)
}
cents, err = payhub.YuanToCents("100")    // 10000, nil
if err != nil {
    log.Fatal(err)
}
```

## 错误处理

所有错误均返回 `*payhub.PayError`，支持 `errors.Is` 和 `errors.As`。

### 哨兵错误

| 哨兵 | 含义 |
|------|------|
| `payhub.ErrOrderPaid` | 订单已支付 |
| `payhub.ErrOrderClosed` | 订单已关闭 |
| `payhub.ErrRefundFailed` | 退款失败 |
| `payhub.ErrInsufficientBalance` | 余额不足 |

### 错误类别（ErrorKind）

| 类别 | 说明 |
|------|------|
| `ErrKindNetwork` | 网络错误（超时、连接拒绝等） |
| `ErrKindSignature` | 签名验证失败 |
| `ErrKindInvalidParam` | 请求参数无效 |
| `ErrKindOrderNotFound` | 订单不存在 |
| `ErrKindOrderPaid` | 订单已支付 |
| `ErrKindOrderClosed` | 订单已关闭 |
| `ErrKindRefundFailed` | 退款失败 |
| `ErrKindInsufficientBalance` | 余额不足 |
| `ErrKindPlatform` | 平台返回的其他错误 |

### 使用示例

```go
resp, err := provider.CreateOrder(ctx, req)
if err != nil {
    // 使用 errors.Is 匹配哨兵错误
    if errors.Is(err, payhub.ErrOrderClosed) {
        log.Println("订单已关闭")
        return
    }

    // 使用 errors.As 获取详细信息
    var payErr *payhub.PayError
    if errors.As(err, &payErr) {
        log.Printf("支付错误: 类别=%s 代码=%s 消息=%s", payErr.Kind, payErr.Code, payErr.Message)
    }
    return
}
```

## 安全注意事项

- **不要在日志中输出私钥、APIv3Key 等敏感信息**
- **使用 KMS 或 Vault 管理密钥和证书**，避免将明文密钥存储在代码或配置文件中
- **异步通知 URL 必须使用 HTTPS**，确保数据传输安全
- 私钥字段支持传入 PEM 内容或文件路径，生产环境建议使用文件路径配合文件权限控制
- **支付宝 NotifyURL / ReturnURL 不要附带额外查询参数**，否则可能导致验签失败
- **微信支付本地证书模式下，平台证书有有效期且不会自动刷新**，建议配合证书监控告警机制，或优先使用自动证书模式

## 许可证

MIT
