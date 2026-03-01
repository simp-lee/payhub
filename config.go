package payhub

import (
	"fmt"
	"os"
	"strings"
)

// WechatPayConfig holds the configuration required to initialize a WeChat Pay client.
type WechatPayConfig struct {
	// AppID is the WeChat application ID (appid).
	AppID string
	// MchID is the merchant ID assigned by WeChat Pay.
	MchID string
	// MchCertSerialNo is the serial number of the merchant API certificate.
	MchCertSerialNo string
	// MchAPIv3Key is the APIv3 key used for response decryption and callback verification.
	MchAPIv3Key string
	// PrivateKey is the merchant private key in PKCS8 PEM format (content or file path).
	PrivateKey string
	// PlatformCert is the WeChat Pay platform certificate in PEM format (content or file path).
	// It is used to verify WeChat Pay response signatures.
	PlatformCert string
}

func (c *WechatPayConfig) normalize() {
	c.AppID = strings.TrimSpace(c.AppID)
	c.MchID = strings.TrimSpace(c.MchID)
	c.MchCertSerialNo = strings.TrimSpace(c.MchCertSerialNo)
	c.MchAPIv3Key = strings.TrimSpace(c.MchAPIv3Key)
	c.PrivateKey = strings.TrimSpace(c.PrivateKey)
	c.PlatformCert = strings.TrimSpace(c.PlatformCert)
}

// validate checks that all required WechatPayConfig fields are present and valid.
// It returns a *PayError with ErrKindInvalidParam if validation fails.
func (c *WechatPayConfig) validate() error {
	c.normalize()

	if c.AppID == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "WechatPayConfig: AppID is required"}
	}
	if c.MchID == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "WechatPayConfig: MchID is required"}
	}
	if c.MchCertSerialNo == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "WechatPayConfig: MchCertSerialNo is required"}
	}
	if c.MchAPIv3Key == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "WechatPayConfig: MchAPIv3Key is required"}
	}
	if c.PrivateKey == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "WechatPayConfig: PrivateKey is required"}
	}
	isPKCS1, err := containsPKCS1PrivateKey(c.PrivateKey)
	if err != nil {
		return &PayError{
			Kind:    ErrKindInvalidParam,
			Message: "WechatPayConfig: failed to read PrivateKey file for validation",
			Err:     err,
		}
	}
	if isPKCS1 {
		return &PayError{
			Kind:    ErrKindInvalidParam,
			Message: "WechatPayConfig: PrivateKey appears to be in PKCS1 format; please convert to PKCS8 (-----BEGIN PRIVATE KEY-----)",
		}
	}
	return nil
}

func containsPKCS1PrivateKey(privateKey string) (bool, error) {
	trimmed := strings.TrimSpace(privateKey)
	if strings.Contains(trimmed, "-----BEGIN RSA PRIVATE KEY-----") {
		return true, nil
	}
	if isPEMContent(trimmed) {
		return false, nil
	}

	data, err := os.ReadFile(trimmed)
	if err != nil {
		return false, fmt.Errorf("read %q: %w", trimmed, err)
	}
	return strings.Contains(string(data), "-----BEGIN RSA PRIVATE KEY-----"), nil
}

// AlipayConfig holds the configuration required to initialize an Alipay client.
//
// Alipay supports two signature verification modes that are mutually exclusive:
//   - Certificate mode: set AppCertPublicKey, AlipayCertPublicKey, and AlipayRootCert.
//   - Public key mode: set AlipayPublicKey only.
type AlipayConfig struct {
	// AppID is the Alipay application ID.
	AppID string
	// PrivateKey is the application private key (PEM content or raw base64 string).
	PrivateKey string
	// IsProduction indicates whether to use the production environment.
	// When false, the sandbox environment is used.
	IsProduction bool
	// AppCertPublicKey is the application public key certificate (PEM content or file path).
	// Required in certificate mode.
	AppCertPublicKey string
	// AlipayCertPublicKey is the Alipay public key certificate (PEM content or file path).
	// Required in certificate mode.
	AlipayCertPublicKey string
	// AlipayRootCert is the Alipay root certificate (PEM content or file path).
	// Required in certificate mode.
	AlipayRootCert string
	// AlipayPublicKey is the Alipay public key (PEM content or raw base64 string).
	// Required in public key mode.
	AlipayPublicKey string
}

func (c *AlipayConfig) normalize() {
	c.AppID = strings.TrimSpace(c.AppID)
	c.PrivateKey = strings.TrimSpace(c.PrivateKey)
	c.AppCertPublicKey = strings.TrimSpace(c.AppCertPublicKey)
	c.AlipayCertPublicKey = strings.TrimSpace(c.AlipayCertPublicKey)
	c.AlipayRootCert = strings.TrimSpace(c.AlipayRootCert)
	c.AlipayPublicKey = strings.TrimSpace(c.AlipayPublicKey)
}

// validate checks that all required AlipayConfig fields are present and consistent.
// It returns a *PayError with ErrKindInvalidParam if validation fails.
func (c *AlipayConfig) validate() error {
	c.normalize()

	if c.AppID == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "AlipayConfig: AppID is required"}
	}
	if c.PrivateKey == "" {
		return &PayError{Kind: ErrKindInvalidParam, Message: "AlipayConfig: PrivateKey is required"}
	}

	hasCert := c.AppCertPublicKey != "" || c.AlipayCertPublicKey != "" || c.AlipayRootCert != ""
	hasPubKey := c.AlipayPublicKey != ""

	// Mutual exclusion: certificate mode and public key mode cannot be used together.
	if hasCert && hasPubKey {
		return &PayError{
			Kind:    ErrKindInvalidParam,
			Message: "AlipayConfig: certificate mode and public key mode are mutually exclusive; do not set AlipayPublicKey together with certificate fields",
		}
	}

	// Certificate mode: all three certificate fields must be provided.
	if hasCert {
		if c.AppCertPublicKey == "" {
			return &PayError{Kind: ErrKindInvalidParam, Message: "AlipayConfig: AppCertPublicKey is required in certificate mode"}
		}
		if c.AlipayCertPublicKey == "" {
			return &PayError{Kind: ErrKindInvalidParam, Message: "AlipayConfig: AlipayCertPublicKey is required in certificate mode"}
		}
		if c.AlipayRootCert == "" {
			return &PayError{Kind: ErrKindInvalidParam, Message: "AlipayConfig: AlipayRootCert is required in certificate mode"}
		}
		return nil
	}

	// Public key mode: AlipayPublicKey must be provided.
	if !hasPubKey {
		return &PayError{
			Kind:    ErrKindInvalidParam,
			Message: "AlipayConfig: either AlipayPublicKey (public key mode) or all three certificate fields (certificate mode) must be provided",
		}
	}

	return nil
}

// isPEMContent reports whether s looks like inline PEM content rather than a file path.
// It returns true if s starts with the PEM header prefix "-----BEGIN".
func isPEMContent(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), "-----BEGIN")
}
