package payhub

import (
	"errors"
	"math"
	"testing"
)

func TestCentsToYuan(t *testing.T) {
	tests := []struct {
		name  string
		cents int64
		want  string
	}{
		{"zero", 0, "0.00"},
		{"one cent", 1, "0.01"},
		{"ten cents", 10, "0.10"},
		{"ninety nine cents", 99, "0.99"},
		{"one yuan", 100, "1.00"},
		{"one yuan one cent", 101, "1.01"},
		{"nine yuan ninety nine cents", 999, "9.99"},
		{"large amount", 10000000000, "100000000.00"},
		{"negative one yuan", -100, "-1.00"},
		{"negative one cent", -1, "-0.01"},
		{"negative ninety nine cents", -99, "-0.99"},
		{"negative complex", -12345, "-123.45"},
		{"min int64", math.MinInt64, "-92233720368547758.08"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CentsToYuan(tt.cents)
			if got != tt.want {
				t.Errorf("CentsToYuan(%d) = %q; want %q", tt.cents, got, tt.want)
			}
		})
	}
}

func TestYuanToCents(t *testing.T) {
	tests := []struct {
		name    string
		yuan    string
		want    int64
		wantErr bool
	}{
		{"zero", "0.00", 0, false},
		{"one cent", "0.01", 1, false},
		{"ten cents", "0.10", 10, false},
		{"ninety nine cents", "0.99", 99, false},
		{"one yuan", "1.00", 100, false},
		{"one yuan one cent", "1.01", 101, false},
		{"nine yuan ninety nine cents", "9.99", 999, false},
		{"large amount", "100000000.00", 10000000000, false},
		{"no decimal", "1", 100, false},
		{"one decimal place", "1.1", 110, false},
		{"just zero", "0", 0, false},
		{"zero with one decimal", "0.0", 0, false},
		{"leading zeros integer", "001.00", 100, false},

		// Error cases
		{"empty string", "", 0, true},
		{"negative value", "-1.00", 0, true},
		{"three decimal places", "1.001", 0, true},
		{"non-numeric", "abc", 0, true},
		{"non-numeric decimal", "1.ab", 0, true},
		{"double dot", "1..00", 0, true},
		{"only dot", ".", 0, true},
		{"trailing dot", "1.", 0, true},
		{"spaces", " 1.00 ", 0, true},
		{"negative zero", "-0.00", 0, true},
		{"overflow yuan", "92233720368547759.00", 0, true},
		{"overflow boundary ok", "92233720368547758.07", 9223372036854775807, false},
		{"overflow boundary fen", "92233720368547758.08", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := YuanToCents(tt.yuan)
			if (err != nil) != tt.wantErr {
				t.Fatalf("YuanToCents(%q) err=%v, wantErr=%v", tt.yuan, err, tt.wantErr)
			}
			if tt.wantErr {
				var pe *PayError
				if !errors.As(err, &pe) {
					t.Fatalf("YuanToCents(%q) error is not *PayError: %v", tt.yuan, err)
				}
				if pe.Kind != ErrKindInvalidParam {
					t.Errorf("YuanToCents(%q) error kind = %v; want %v", tt.yuan, pe.Kind, ErrKindInvalidParam)
				}
				return
			}
			if got != tt.want {
				t.Errorf("YuanToCents(%q) = %d; want %d", tt.yuan, got, tt.want)
			}
		})
	}
}
