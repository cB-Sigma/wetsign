package upi

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/cB-Sigma/wetsign/gate"
)

// Plain digits, Western grouping (1,234,567) or Indian grouping (12,34,567), no leading zero, then at most two
// decimals. At most 13 integer digits, so the amount in paise fits an int64 with room to spare.
var (
	plainRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,12})$`)
	westernRE = regexp.MustCompile(`^[1-9][0-9]{0,2}(,[0-9]{3})+$`)
	indianRE  = regexp.MustCompile(`^[1-9][0-9]?(,[0-9]{2})*,[0-9]{3}$`)
)

// ParseRupees reads a plain rupee amount, strictly, and returns it in paise: "₹5,000" is 500000, "1,24,000.50" is
// 12400050. An optional leading "₹" is allowed. Signs, exponents, spaces inside the number, misplaced separators
// ("5,00"), more than two decimals and anything else are errors.
func ParseRupees(s string) (int64, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSpace(strings.TrimPrefix(s, "₹"))
	whole, frac, dot := strings.Cut(s, ".")
	if dot && (len(frac) < 1 || len(frac) > 2 || strings.Trim(frac, "0123456789") != "") {
		return 0, errors.New("upi: not an amount")
	}
	if !plainRE.MatchString(whole) && !westernRE.MatchString(whole) && !indianRE.MatchString(whole) {
		return 0, errors.New("upi: not an amount")
	}
	digits := strings.ReplaceAll(whole, ",", "")
	if len(digits) > 13 {
		return 0, errors.New("upi: amount too large")
	}
	rupees, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, errors.New("upi: not an amount")
	}
	var paise int64
	if dot {
		if len(frac) == 1 {
			frac += "0"
		}
		paise, _ = strconv.ParseInt(frac, 10, 64)
	}
	total := rupees*100 + paise
	if total <= 0 {
		return 0, errors.New("upi: the amount must be positive")
	}
	return total, nil
}

// FromSummaryFields returns a Config.Amount that reads the amount and the payee from the stored action's summary
// fields with exactly these labels. Each label must appear once; the currency is INR.
func FromSummaryFields(amountLabel, payeeLabel string) func(gate.Action) (int64, string, string, error) {
	return func(act gate.Action) (int64, string, string, error) {
		amount, err := field(act.Summary, amountLabel)
		if err != nil {
			return 0, "", "", err
		}
		payee, err := field(act.Summary, payeeLabel)
		if err != nil {
			return 0, "", "", err
		}
		minor, err := ParseRupees(amount)
		if err != nil {
			return 0, "", "", err
		}
		return minor, "INR", payee, nil
	}
}

func field(s gate.Summary, label string) (string, error) {
	found, n := "", 0
	for _, f := range s.Fields {
		if f.Label == label {
			found, n = f.Value, n+1
		}
	}
	if n != 1 || strings.TrimSpace(found) == "" {
		return "", errors.New("upi: the summary does not carry exactly one " + strconv.Quote(label))
	}
	return strings.TrimSpace(found), nil
}

// FormatAmount writes an amount for a person: "₹5,000" or "₹1,24,000.50" for INR, "USD 12.50" otherwise.
func FormatAmount(minor int64, currency string) string {
	whole, frac := minor/100, minor%100
	digits := strconv.FormatInt(whole, 10)
	if currency == "INR" {
		// Indian grouping: the last three digits, then pairs.
		if len(digits) > 3 {
			head, tail := digits[:len(digits)-3], digits[len(digits)-3:]
			var parts []string
			for len(head) > 2 {
				parts = append([]string{head[len(head)-2:]}, parts...)
				head = head[:len(head)-2]
			}
			parts = append([]string{head}, parts...)
			digits = strings.Join(parts, ",") + "," + tail
		}
		digits = "₹" + digits
	} else {
		digits = currency + " " + digits
	}
	if frac != 0 {
		digits += "." + strconv.FormatInt(100+frac, 10)[1:]
	}
	return digits
}
