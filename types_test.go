package payhub

import "testing"

func TestPayMethodString(t *testing.T) {
	tests := []struct {
		name string
		m    PayMethod
		want string
	}{
		{"JSAPI", PayMethodJSAPI, "JSAPI"},
		{"Native", PayMethodNative, "Native"},
		{"H5", PayMethodH5, "H5"},
		{"App", PayMethodApp, "App"},
		{"PC", PayMethodPC, "PC"},
		{"unknown", PayMethod(99), "PayMethod(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.m.String(); got != tt.want {
				t.Errorf("PayMethod(%d).String() = %q; want %q", tt.m, got, tt.want)
			}
		})
	}
}

func TestPayMethodIsValid(t *testing.T) {
	tests := []struct {
		name string
		m    PayMethod
		want bool
	}{
		{"JSAPI", PayMethodJSAPI, true},
		{"Native", PayMethodNative, true},
		{"H5", PayMethodH5, true},
		{"App", PayMethodApp, true},
		{"PC", PayMethodPC, true},
		{"zero", PayMethod(0), false},
		{"negative", PayMethod(-1), false},
		{"out of range", PayMethod(99), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.m.IsValid(); got != tt.want {
				t.Errorf("PayMethod(%d).IsValid() = %v; want %v", tt.m, got, tt.want)
			}
		})
	}
}

func TestOrderStatusString(t *testing.T) {
	tests := []struct {
		name string
		s    OrderStatus
		want string
	}{
		{"Pending", OrderStatusPending, "Pending"},
		{"Paid", OrderStatusPaid, "Paid"},
		{"Closed", OrderStatusClosed, "Closed"},
		{"Refunding", OrderStatusRefunding, "Refunding"},
		{"unknown", OrderStatus(99), "OrderStatus(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.String(); got != tt.want {
				t.Errorf("OrderStatus(%d).String() = %q; want %q", tt.s, got, tt.want)
			}
		})
	}
}

func TestOrderStatusIsValid(t *testing.T) {
	tests := []struct {
		name string
		s    OrderStatus
		want bool
	}{
		{"Pending", OrderStatusPending, true},
		{"Paid", OrderStatusPaid, true},
		{"Closed", OrderStatusClosed, true},
		{"Refunding", OrderStatusRefunding, true},
		{"zero", OrderStatus(0), false},
		{"negative", OrderStatus(-1), false},
		{"out of range", OrderStatus(99), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.IsValid(); got != tt.want {
				t.Errorf("OrderStatus(%d).IsValid() = %v; want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestRefundStatusString(t *testing.T) {
	tests := []struct {
		name string
		s    RefundStatus
		want string
	}{
		{"Processing", RefundStatusProcessing, "Processing"},
		{"Success", RefundStatusSuccess, "Success"},
		{"Closed", RefundStatusClosed, "Closed"},
		{"Abnormal", RefundStatusAbnormal, "Abnormal"},
		{"unknown", RefundStatus(99), "RefundStatus(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.String(); got != tt.want {
				t.Errorf("RefundStatus(%d).String() = %q; want %q", tt.s, got, tt.want)
			}
		})
	}
}

func TestRefundStatusIsValid(t *testing.T) {
	tests := []struct {
		name string
		s    RefundStatus
		want bool
	}{
		{"Processing", RefundStatusProcessing, true},
		{"Success", RefundStatusSuccess, true},
		{"Closed", RefundStatusClosed, true},
		{"Abnormal", RefundStatusAbnormal, true},
		{"zero", RefundStatus(0), false},
		{"negative", RefundStatus(-1), false},
		{"out of range", RefundStatus(99), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.IsValid(); got != tt.want {
				t.Errorf("RefundStatus(%d).IsValid() = %v; want %v", tt.s, got, tt.want)
			}
		})
	}
}
