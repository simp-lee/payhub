package payhub

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsPEMContent(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"pem_private_key", "-----BEGIN PRIVATE KEY-----\nMIIE...", true},
		{"pem_rsa_private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE...", true},
		{"pem_certificate", "-----BEGIN CERTIFICATE-----\nMIIE...", true},
		{"file_path", "/path/to/key.pem", false},
		{"empty_string", "", false},
		{"random_text", "some random text", false},
		{"begin_not_at_start", "xx-----BEGIN PRIVATE KEY-----", false},
		{"leading_whitespace_pem", "  \n\t-----BEGIN PRIVATE KEY-----\nMIIE...", true},
		{"trailing_whitespace_pem", "-----BEGIN CERTIFICATE-----\nMIIE...\n  \n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isPEMContent(tt.input)
			if got != tt.want {
				t.Errorf("isPEMContent(%q) = %v; want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestWechatPayConfig_validate(t *testing.T) {
	validCfg := func() WechatPayConfig {
		return WechatPayConfig{
			AppID:           "wx1234",
			MchID:           "mch1234",
			MchCertSerialNo: "serial123",
			MchAPIv3Key:     "v3key123",
			PrivateKey:      "-----BEGIN PRIVATE KEY-----\nMIIE...",
		}
	}

	t.Run("valid_config", func(t *testing.T) {
		cfg := validCfg()
		if err := cfg.validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("empty_appid", func(t *testing.T) {
		cfg := validCfg()
		cfg.AppID = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "AppID")
	})

	t.Run("empty_mchid", func(t *testing.T) {
		cfg := validCfg()
		cfg.MchID = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "MchID")
	})

	t.Run("empty_mch_cert_serial_no", func(t *testing.T) {
		cfg := validCfg()
		cfg.MchCertSerialNo = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "MchCertSerialNo")
	})

	t.Run("empty_mch_apiv3_key", func(t *testing.T) {
		cfg := validCfg()
		cfg.MchAPIv3Key = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "MchAPIv3Key")
	})

	t.Run("empty_private_key", func(t *testing.T) {
		cfg := validCfg()
		cfg.PrivateKey = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "PrivateKey")
	})

	t.Run("pkcs1_private_key", func(t *testing.T) {
		cfg := validCfg()
		cfg.PrivateKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
		err := cfg.validate()
		assertInvalidParamError(t, err, "PKCS8")
	})

	t.Run("pkcs1_private_key_file_path", func(t *testing.T) {
		cfg := validCfg()
		dir := t.TempDir()
		path := filepath.Join(dir, "pkcs1.pem")
		if err := os.WriteFile(path, []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE..."), 0600); err != nil {
			t.Fatalf("write private key file: %v", err)
		}
		cfg.PrivateKey = path
		err := cfg.validate()
		assertInvalidParamError(t, err, "PKCS8")
	})

	t.Run("private_key_file_path_read_error", func(t *testing.T) {
		cfg := validCfg()
		cfg.PrivateKey = "/nonexistent/path/private_key.pem"
		err := cfg.validate()
		assertInvalidParamError(t, err, "failed to read PrivateKey file")
	})
}

func TestAlipayConfig_validate(t *testing.T) {
	validCertCfg := func() AlipayConfig {
		return AlipayConfig{
			AppID:               "app1234",
			PrivateKey:          "MIIEvQIBADANBg...",
			IsProduction:        true,
			AppCertPublicKey:    "-----BEGIN CERTIFICATE-----\ncert...",
			AlipayCertPublicKey: "-----BEGIN CERTIFICATE-----\nalipay...",
			AlipayRootCert:      "-----BEGIN CERTIFICATE-----\nroot...",
		}
	}

	validPubKeyCfg := func() AlipayConfig {
		return AlipayConfig{
			AppID:           "app1234",
			PrivateKey:      "MIIEvQIBADANBg...",
			IsProduction:    true,
			AlipayPublicKey: "-----BEGIN PUBLIC KEY-----\npub...",
		}
	}

	t.Run("valid_cert_mode", func(t *testing.T) {
		cfg := validCertCfg()
		if err := cfg.validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("valid_public_key_mode", func(t *testing.T) {
		cfg := validPubKeyCfg()
		if err := cfg.validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("empty_appid", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AppID = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "AppID")
	})

	t.Run("empty_private_key", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.PrivateKey = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "PrivateKey")
	})

	t.Run("mutual_exclusion_both_set", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AlipayPublicKey = "-----BEGIN PUBLIC KEY-----\npub..."
		err := cfg.validate()
		assertInvalidParamError(t, err, "mutually exclusive")
	})

	t.Run("cert_mode_whitespace_public_key_treated_as_empty", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AlipayPublicKey = "  \n\t  "
		if err := cfg.validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("cert_mode_missing_app_cert", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AppCertPublicKey = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "AppCertPublicKey")
	})

	t.Run("cert_mode_missing_alipay_cert", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AlipayCertPublicKey = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "AlipayCertPublicKey")
	})

	t.Run("cert_mode_missing_root_cert", func(t *testing.T) {
		cfg := validCertCfg()
		cfg.AlipayRootCert = ""
		err := cfg.validate()
		assertInvalidParamError(t, err, "AlipayRootCert")
	})

	t.Run("neither_cert_nor_public_key", func(t *testing.T) {
		cfg := AlipayConfig{
			AppID:      "app1234",
			PrivateKey: "MIIEvQIBADANBg...",
		}
		err := cfg.validate()
		assertInvalidParamError(t, err, "AlipayPublicKey")
	})
}

// assertInvalidParamError asserts err is a *PayError with ErrKindInvalidParam
// and that the message contains substr.
func assertInvalidParamError(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var pe *PayError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *PayError, got %T: %v", err, err)
	}
	if pe.Kind != ErrKindInvalidParam {
		t.Errorf("Kind = %v; want ErrKindInvalidParam", pe.Kind)
	}
	if !strings.Contains(pe.Message, substr) {
		t.Errorf("message %q does not contain %q", pe.Message, substr)
	}
}
