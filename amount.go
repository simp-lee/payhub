package payhub

import (
	"math"
	"strconv"
	"strings"
)

// CentsToYuan converts an amount in cents (分) to a yuan (元) string
// with exactly two decimal places (e.g., 100 → "1.00", 1 → "0.01").
//
// The conversion uses pure integer arithmetic with no floating-point operations.
// Negative amounts produce a negative string (e.g., -100 → "-1.00").
func CentsToYuan(cents int64) string {
	// -math.MinInt64 overflows int64; handle with a hard-coded result.
	if cents == math.MinInt64 {
		return "-92233720368547758.08"
	}

	negative := cents < 0
	if negative {
		cents = -cents
	}

	yuan := cents / 100
	fen := cents % 100

	var b strings.Builder
	if negative {
		b.WriteByte('-')
	}
	b.WriteString(strconv.FormatInt(yuan, 10))
	b.WriteByte('.')
	if fen < 10 {
		b.WriteByte('0')
	}
	b.WriteString(strconv.FormatInt(fen, 10))

	return b.String()
}

// YuanToCents converts a yuan (元) string to an amount in cents (分).
//
// Accepted formats: "1.00", "1.0", "1" (no decimal means whole yuan).
// The string must be non-negative, non-empty, and contain at most two decimal places.
// All parsing is pure string-based with no floating-point conversion.
//
// Returns a [*PayError] with [ErrKindInvalidParam] for invalid input.
func YuanToCents(yuan string) (int64, error) {
	if yuan == "" {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount must not be empty"}
	}

	if strings.ContainsAny(yuan, "- \t") {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount must not be negative or contain whitespace"}
	}

	parts := strings.Split(yuan, ".")
	if len(parts) > 2 {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount contains multiple decimal points"}
	}

	intPart := parts[0]
	if intPart == "" {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount has no integer part"}
	}

	yuanVal, err := strconv.ParseInt(intPart, 10, 64)
	if err != nil {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount integer part is not numeric: " + intPart}
	}

	var fenVal int64
	if len(parts) == 2 {
		decPart := parts[1]
		if len(decPart) == 0 {
			return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount has trailing decimal point with no digits"}
		}
		if len(decPart) > 2 {
			return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount has more than 2 decimal places"}
		}

		f, err := strconv.ParseInt(decPart, 10, 64)
		if err != nil {
			return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount decimal part is not numeric: " + decPart}
		}

		if len(decPart) == 1 {
			f *= 10 // "1.1" → 10 fen
		}
		fenVal = f
	}

	if yuanVal > math.MaxInt64/100 || (yuanVal == math.MaxInt64/100 && fenVal > math.MaxInt64%100) {
		return 0, &PayError{Kind: ErrKindInvalidParam, Message: "yuan amount overflows int64 cents"}
	}

	return yuanVal*100 + fenVal, nil
}
