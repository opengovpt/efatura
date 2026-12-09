package efatura

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	reDocNo            = regexp.MustCompile(`^[^ ]+ [^/^ ]+/[0-9]+$`)
	reHashChars        = regexp.MustCompile(`^(0|[^^\r\n]{4})$`)
	reMonetary         = regexp.MustCompile(`^[0-9]{1,13}(\.[0-9]{1,2})?$`)
	rePercentage       = regexp.MustCompile(`^(100(\.0{1,2})?|[0-9]{1,2}(\.[0-9]{1,2})?)$`)
	reTaxCountryRegion = regexp.MustCompile(`^([A-Z]{2}|PT-MA|PT-AC)$`)
	reTaxIDCountry     = regexp.MustCompile(`^([A-Z]{2}|Desconhecido)$`)
	reTaxExemptionCode = regexp.MustCompile(`^(M[0-9]{2})+$`)
	reTaxCode          = regexp.MustCompile(`^(RED|INT|NOR|ISE|OUT|[a-zA-Z0-9.]+|NS|NA)$`)
	reEACCode          = regexp.MustCompile(`^[0-9]{5}$`)
	reValidationCode   = regexp.MustCompile(`^[A-Za-z0-9]{8}$`)
	reATCUD            = regexp.MustCompile(`^(0|[A-Za-z0-9]{8})-[1-9][0-9]{0,24}$`)
	reISO2             = regexp.MustCompile(`^[A-Z]{2}$`)
	reDigits           = regexp.MustCompile(`^[0-9]+$`)
	rePostalCodePT     = regexp.MustCompile(`^[0-9]{4}-[0-9]{3}$`)
	reDecimal          = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// ValidNIF reports whether s is a syntactically valid 9-digit Portuguese NIF
// (valid prefix and mod-11 check digit, including 999999990 for final consumer).
func ValidNIF(s string) bool {
	if len(s) != 9 {
		return false
	}
	for i := 0; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	// Official AT NIF prefixes: single-digit 1,2,3,5,6,8 or two-digit 45,70,71,72,74,75,77,78,79,90,91,98,99.
	switch s[0] {
	case '1', '2', '3', '5', '6', '8':
		// valid
	default:
		switch s[:2] {
		case "45", "70", "71", "72", "74", "75", "77", "78", "79", "90", "91", "98", "99":
			// valid
		default:
			return false
		}
	}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += int(s[i]-'0') * (9 - i)
	}
	rem := sum % 11
	check := 11 - rem
	if rem < 2 {
		check = 0
	}
	return int(s[8]-'0') == check
}

// ValidDocumentNo reports whether s matches Fatcorews.wsdl's DocumentNumber / InvoiceNo / PaymentRefNo rule:
// 1..60 characters matching `[^ ]+ [^/^ ]+/[0-9]+` (e.g. "FT A2026/1").
func ValidDocumentNo(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= 60 && reDocNo.MatchString(s)
}

// ValidValidationCode reports whether s is an 8-character alphanumeric AT series validation code.
func ValidValidationCode(s string) bool {
	return reValidationCode.MatchString(s)
}

// ValidATCUD reports whether s matches Portaria n.º 195/2020's ATCUD format:
// `<validationCode>-<seq>` where validationCode is "0" or an 8-character alphanumeric code,
// and seq is a positive integer up to 25 digits (and total length <= 100).
func ValidATCUD(s string) bool {
	return len(s) <= 100 && reATCUD.MatchString(s)
}

// FormatATCUD formats an ATCUD value (`<validationCode>-<seq>`) from an AT series validation code
// (or "" / "0" when no series code was communicated) and a positive sequence number.
func FormatATCUD(validationCode string, seq uint64) (string, error) {
	if seq == 0 {
		return "", fmt.Errorf("sequence number must be at least 1")
	}
	code := validationCode
	if code == "" {
		code = "0"
	}
	if code != "0" && !ValidValidationCode(code) {
		return "", fmt.Errorf("validation code must be \"0\" or 8 alphanumeric characters")
	}
	return code + "-" + strconv.FormatUint(seq, 10), nil
}

// ValidHashCharacters reports whether s matches Fatcorews.wsdl's HashCharacters pattern (`[0]|[^^]{4}`).
func ValidHashCharacters(s string) bool {
	return reHashChars.MatchString(s)
}

// ValidDate reports whether s is a valid YYYY-MM-DD calendar date (xsd:date).
func ValidDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Format("2006-01-02") == s
}

// ValidDateTime reports whether s is a valid xsd:dateTime timestamp
// (YYYY-MM-DDTHH:MM:SS, with optional fractional seconds and Z / ±HH:MM offset).
func ValidDateTime(s string) bool {
	layouts := []string{
		"2006-01-02T15:04:05",
		"2006-01-02T15:04:05.999999999",
		time.RFC3339,
		time.RFC3339Nano,
	}
	for _, layout := range layouts {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

// ValidMonetary reports whether s is a non-negative decimal in [0.00, 9999999999999.99]
// with at most 2 fractional digits (Fatcorews.wsdl MonetaryType).
func ValidMonetary(s string) bool {
	return reMonetary.MatchString(s)
}

// ValidPercentage reports whether s is a decimal percentage in [0.00, 100.00]
// with at most 2 fractional digits (Fatcorews.wsdl PercentageType).
func ValidPercentage(s string) bool {
	return rePercentage.MatchString(s)
}

// ValidTaxCountryRegion reports whether s matches `[A-Z]{2}|PT-MA|PT-AC`.
func ValidTaxCountryRegion(s string) bool {
	return reTaxCountryRegion.MatchString(s)
}

// ValidTaxIDCountry reports whether s matches `[A-Z]{2}|Desconhecido`.
func ValidTaxIDCountry(s string) bool {
	return reTaxIDCountry.MatchString(s)
}

// ValidTaxExemptionCode reports whether s matches `(M[0-9]{2})+` (Fatcorews.wsdl TaxExemptionCode).
func ValidTaxExemptionCode(s string) bool {
	return reTaxExemptionCode.MatchString(s)
}

// ValidTaxCode reports whether s matches Fatcorews.wsdl TaxCode (1..10 chars).
func ValidTaxCode(s string) bool {
	return len(s) >= 1 && len(s) <= 10 && reTaxCode.MatchString(s)
}

// ValidEACCode reports whether s is a 5-digit Portuguese CAE code.
func ValidEACCode(s string) bool {
	return reEACCode.MatchString(s)
}

// ValidSeriesID reports whether s is a valid SeriesWS series identifier:
// 1..35 characters, no whitespace or '/' (compatible with both SeriesWS and InvoiceNo).
func ValidSeriesID(s string) bool {
	n := utf8.RuneCountInString(s)
	if n < 1 || n > 35 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n/") {
		return false
	}
	return true
}

// ValidDocClassType reports whether docType is allowed under docClass in SeriesWS.
func ValidDocClassType(docClass, docType string) bool {
	list, ok := SeriesDocTypesByClass[docClass]
	if !ok {
		return false
	}
	_, found := Find(list, docType)
	return found
}

// validSeqString validates an xsd:integer sequence number >= 1 with at most 25 digits (SeriesWS numSeqType).
func validSeqString(s string) bool {
	if len(s) < 1 || len(s) > 25 || !reDigits.MatchString(s) {
		return false
	}
	// Must be >= 1 (at least one non-zero digit).
	return strings.TrimLeft(s, "0") != ""
}

// validCertNumber validates an AT software certificate number (0..9999 for SeriesWS numCertSWFaturType).
func validCertNumber(n int) bool {
	return n >= 0 && n <= 9999
}

// validBinaryIndicator reports whether n is 0 or 1.
func validBinaryIndicator(n int) bool {
	return n == 0 || n == 1
}

// validISO2 reports whether s is a 2-letter uppercase ISO country code.
func validISO2(s string) bool {
	return reISO2.MatchString(s)
}

// ValidPostalCodePT reports whether s matches documentosTransporte.wsdl PostalCodePT (NNNN-NNN).
func ValidPostalCodePT(s string) bool {
	return rePostalCodePT.MatchString(s)
}

// ValidDecimal reports whether s is a non-negative decimal (SAFdecimalType / SAFmonetaryType).
func ValidDecimal(s string) bool {
	return reDecimal.MatchString(s)
}
