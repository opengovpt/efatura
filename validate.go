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
	// Portaria n.º 195/2020: "<ValidationCode>-<Seq>" (or "0-<Seq>" when no series validation code was communicated).
	reATCUD        = regexp.MustCompile(`^(0|[A-Za-z0-9]{8})-[1-9][0-9]{0,24}$`)
	reDigits       = regexp.MustCompile(`^[0-9]+$`)
	rePostalCodePT = regexp.MustCompile(`^[0-9]{4}-[0-9]{3}$`)
	reDecimal      = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
	reDateISO      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	reDateTimeISO  = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})?$`)
)

// hasControlChars reports whether s contains invalid UTF-8 or any XML-hostile control character
// (C0 controls 0x00..0x1F, DEL 0x7F, C1 controls 0x80..0x9F, or U+FFFE/U+FFFF).
func hasControlChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0xFFFE || r == 0xFFFF {
			return true
		}
	}
	return false
}

func validText(s string, minLen, maxLen int) bool {
	if hasControlChars(s) {
		return false
	}
	n := utf8.RuneCountInString(s)
	return n >= minLen && n <= maxLen
}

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
// 1..60 characters without control characters matching `[^ ]+ [^/^ ]+/[0-9]+` (e.g. "FT A2026/1").
func ValidDocumentNo(s string) bool {
	return validText(s, 1, 60) && reDocNo.MatchString(s)
}

// ValidValidationCode reports whether s is an 8-character uppercase alphanumeric AT series validation code.
func ValidValidationCode(s string) bool {
	return reValidationCode.MatchString(s)
}

// ValidATCUD reports whether s matches Portaria n.º 195/2020's ATCUD format:
// `<validationCode>-<seq>` where validationCode is "0" (when no series code was communicated)
// or an 8-character uppercase alphanumeric code, and seq is a positive integer up to 25 digits (length <= 100).
func ValidATCUD(s string) bool {
	return len(s) <= 100 && reATCUD.MatchString(s)
}

// atcudMatchesDocNo verifies that the sequence number after '-' in atcud matches the
// numeric sequence after the last '/' in docNo (ignoring any leading zeros in docNo).
func atcudMatchesDocNo(atcud, docNo string) bool {
	_, atcudSeq, ok := strings.Cut(atcud, "-")
	if !ok || atcudSeq == "" {
		return false
	}
	slash := strings.LastIndexByte(docNo, '/')
	if slash < 0 || slash+1 >= len(docNo) {
		return false
	}
	docSeq := strings.TrimLeft(docNo[slash+1:], "0")
	return docSeq != "" && docSeq == atcudSeq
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
		return "", fmt.Errorf("validation code must be \"0\" or 8 uppercase alphanumeric characters")
	}
	return code + "-" + strconv.FormatUint(seq, 10), nil
}

// ValidHashCharacters reports whether s matches Fatcorews.wsdl's HashCharacters pattern (`[0]|[^^]{4}`)
// without control characters.
func ValidHashCharacters(s string) bool {
	return !hasControlChars(s) && reHashChars.MatchString(s)
}

// ValidDate reports whether s is a valid YYYY-MM-DD calendar date (xsd:date, year >= 0001).
func ValidDate(s string) bool {
	if !reDateISO.MatchString(s) || strings.HasPrefix(s, "0000-") {
		return false
	}
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Format("2006-01-02") == s
}

// ValidDateTime reports whether s is a valid strict xsd:dateTime timestamp
// (YYYY-MM-DDTHH:MM:SS[.frac][Z|±HH:MM], year >= 0001). Rejects single-digit hours and comma fractions.
func ValidDateTime(s string) bool {
	m := reDateTimeISO.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	if !ValidDate(m[1]) {
		return false
	}
	if _, err := time.Parse("15:04:05", m[2]); err != nil {
		return false
	}
	if tz := m[4]; tz != "" && tz != "Z" {
		if len(tz) != 6 || (tz[0] != '+' && tz[0] != '-') || tz[3] != ':' {
			return false
		}
		hh := int(tz[1]-'0')*10 + int(tz[2]-'0')
		mm := int(tz[4]-'0')*10 + int(tz[5]-'0')
		if hh > 14 || mm > 59 || (hh == 14 && mm != 0) {
			return false
		}
	}
	return true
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
// 1..35 characters, no control characters, whitespace, '/', '^', '*' or ':' (safe across SeriesWS, InvoiceNo and QR codes).
func ValidSeriesID(s string) bool {
	if !validText(s, 1, 35) {
		return false
	}
	if strings.ContainsAny(s, " /^*:") {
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
	return strings.TrimLeft(s, "0") != ""
}

// validCertNumber validates an AT software certificate number (0..9999 for SeriesWS and QR field R).
func validCertNumber(n int) bool {
	return n >= 0 && n <= 9999
}

// validBinaryIndicator reports whether n is 0 or 1.
func validBinaryIndicator(n int) bool {
	return n == 0 || n == 1
}

// ValidPostalCodePT reports whether s matches documentosTransporte.wsdl PostalCodePT (NNNN-NNN).
func ValidPostalCodePT(s string) bool {
	return rePostalCodePT.MatchString(s)
}

// ValidDecimal reports whether s is a non-negative decimal (SAFdecimalType / SAFmonetaryType).
func ValidDecimal(s string) bool {
	return len(s) <= 32 && reDecimal.MatchString(s)
}
