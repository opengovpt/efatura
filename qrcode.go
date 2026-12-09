package efatura

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// QRCode represents a Portuguese fiscal QR code payload per Portaria n.º 195/2020
// and AT's "Especificações Técnicas — Código QR".
type QRCode struct {
	IssuerNIF       string       `json:"issuerNIF"`                // A: Issuer 9-digit NIF
	CustomerNIF     string       `json:"customerNIF"`              // B: Customer NIF (or 999999990)
	CustomerCountry string       `json:"customerCountry"`          // C: ISO-2 country code or Desconhecido
	DocType         string       `json:"docType"`                  // D: Document type (FT, FR, FS, NC, ND, ...)
	DocStatus       string       `json:"docStatus"`                // E: Document status (N, A, F, S)
	DocDate         string       `json:"docDate"`                  // F: Document date (YYYYMMDD or YYYY-MM-DD)
	DocID           string       `json:"docID"`                    // G: Unique document number (e.g. "FT A2026/1")
	ATCUD           string       `json:"atcud"`                    // H: ATCUD (<ValidationCode>-<Seq>)
	TaxSpaces       []QRTaxSpace `json:"taxSpaces"`                // I, J, K: 1..3 fiscal spaces
	NonTaxable      string       `json:"nonTaxable,omitempty"`     // L: Non-subject / non-taxable amount
	StampDuty       string       `json:"stampDuty,omitempty"`      // M: Imposto do Selo
	TotalTax        string       `json:"totalTax"`                 // N: Total tax
	GrossTotal      string       `json:"grossTotal"`               // O: Document gross total
	WithholdingTax  string       `json:"withholdingTax,omitempty"` // P: Withholding tax
	Hash            string       `json:"hash"`                     // Q: 4 hash characters (or "0")
	CertNumber      int          `json:"certNumber"`               // R: AT software certificate number (0 if none)
	OtherInfo       string       `json:"otherInfo,omitempty"`      // S: Optional extra info (max 65 chars)
}

// QRTaxSpace represents one fiscal space group (I, J or K) in an AT fiscal QR code.
type QRTaxSpace struct {
	Region           string `json:"region"`                     // 1: PT, PT-AC, PT-MA, ISO-2, or "0"
	ExemptBase       string `json:"exemptBase,omitempty"`       // 2: VAT-exempt taxable base
	ReducedBase      string `json:"reducedBase,omitempty"`      // 3: Reduced-rate taxable base
	ReducedTax       string `json:"reducedTax,omitempty"`       // 4: Reduced-rate VAT total
	IntermediateBase string `json:"intermediateBase,omitempty"` // 5: Intermediate-rate taxable base
	IntermediateTax  string `json:"intermediateTax,omitempty"`  // 6: Intermediate-rate VAT total
	NormalBase       string `json:"normalBase,omitempty"`       // 7: Normal-rate taxable base
	NormalTax        string `json:"normalTax,omitempty"`        // 8: Normal-rate VAT total
}

var validQRDocTypes = func() map[string]bool {
	m := make(map[string]bool)
	for _, list := range SeriesDocTypesByClass {
		for _, c := range list {
			m[c.Code] = true
		}
	}
	for _, c := range InvoiceTypes {
		m[c.Code] = true
	}
	for _, c := range WorkTypes {
		m[c.Code] = true
	}
	for _, c := range PaymentTypes {
		m[c.Code] = true
	}
	return m
}()

func normalizeQRDate(s string) (string, bool) {
	if len(s) == 8 && reDigits.MatchString(s) {
		iso := s[0:4] + "-" + s[4:6] + "-" + s[6:8]
		if ValidDate(iso) {
			return s, true
		}
		return "", false
	}
	if ValidDate(s) {
		return strings.ReplaceAll(s, "-", ""), true
	}
	return "", false
}

func validQRRegion(s string) bool {
	return s == "0" || ValidTaxCountryRegion(s)
}

func formatQRMonetary(s string) (string, bool) {
	if !ValidMonetary(s) {
		return "", false
	}
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		frac := s[dot+1:]
		if len(frac) == 1 {
			return s + "0", true
		}
		return s, true
	}
	return s + ".00", true
}

// Check validates q against Portaria n.º 195/2020 and AT's QR code technical specification.
func (q QRCode) Check() error {
	var ps Problems
	if !ValidNIF(q.IssuerNIF) {
		ps.add("IssuerNIF", "must be a valid 9-digit Portuguese NIF")
	}
	if q.CustomerNIF == "" || utf8.RuneCountInString(q.CustomerNIF) > 30 || strings.ContainsAny(q.CustomerNIF, "*:") {
		ps.add("CustomerNIF", "must be 1..30 characters without '*' or ':'")
	} else if q.CustomerCountry == "PT" && !ValidNIF(q.CustomerNIF) {
		ps.add("CustomerNIF", "must be a valid 9-digit Portuguese NIF when CustomerCountry is PT")
	}
	if !ValidTaxIDCountry(q.CustomerCountry) {
		ps.add("CustomerCountry", "must be an ISO-2 country code or Desconhecido")
	}
	if !validQRDocTypes[q.DocType] {
		ps.add("DocType", "must be a valid AT document type (e.g. FT, FS, FR, NC, ND, RC)")
	}
	if _, ok := Find(InvoiceStatuses, q.DocStatus); !ok {
		ps.add("DocStatus", "must be one of N, A, F, S")
	}
	if _, ok := normalizeQRDate(q.DocDate); !ok {
		ps.add("DocDate", "must be a valid date in YYYYMMDD or YYYY-MM-DD format")
	}
	if !ValidDocumentNo(q.DocID) || strings.ContainsAny(q.DocID, "*:") {
		ps.add("DocID", "must match '<Type> <Series>/<Number>' without '*' or ':'")
	}
	if !ValidATCUD(q.ATCUD) {
		ps.add("ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
	}
	if len(q.TaxSpaces) < 1 || len(q.TaxSpaces) > 3 {
		ps.add("TaxSpaces", "must have between 1 and 3 fiscal spaces (I, J, K)")
	}
	seenRegions := map[string]bool{}
	for i, ts := range q.TaxSpaces {
		p := fmt.Sprintf("TaxSpaces[%d]", i)
		if !validQRRegion(ts.Region) {
			ps.add(p+".Region", "must be PT, PT-AC, PT-MA, an ISO-2 code, or \"0\"")
		} else {
			if i > 0 && ts.Region == "0" {
				ps.add(p+".Region", "additional tax spaces (J, K) cannot use region \"0\"")
			}
			if seenRegions[ts.Region] {
				ps.add(p+".Region", "duplicate tax space region "+ts.Region)
			}
			seenRegions[ts.Region] = true
		}
		if ts.Region == "0" {
			if ts.ExemptBase != "" || ts.ReducedBase != "" || ts.ReducedTax != "" ||
				ts.IntermediateBase != "" || ts.IntermediateTax != "" ||
				ts.NormalBase != "" || ts.NormalTax != "" {
				ps.add(p, "amounts must be empty when Region is \"0\"")
			}
		} else {
			checkOptMonetary(&ps, p+".ExemptBase", ts.ExemptBase)
			checkOptMonetary(&ps, p+".ReducedBase", ts.ReducedBase)
			checkOptMonetary(&ps, p+".ReducedTax", ts.ReducedTax)
			checkOptMonetary(&ps, p+".IntermediateBase", ts.IntermediateBase)
			checkOptMonetary(&ps, p+".IntermediateTax", ts.IntermediateTax)
			checkOptMonetary(&ps, p+".NormalBase", ts.NormalBase)
			checkOptMonetary(&ps, p+".NormalTax", ts.NormalTax)
		}
	}
	checkOptMonetary(&ps, "NonTaxable", q.NonTaxable)
	checkOptMonetary(&ps, "StampDuty", q.StampDuty)
	if !ValidMonetary(q.TotalTax) {
		ps.add("TotalTax", "must be a non-negative monetary decimal")
	}
	if !ValidMonetary(q.GrossTotal) {
		ps.add("GrossTotal", "must be a non-negative monetary decimal")
	}
	checkOptMonetary(&ps, "WithholdingTax", q.WithholdingTax)
	if !ValidHashCharacters(q.Hash) || strings.ContainsAny(q.Hash, "*:") {
		ps.add("Hash", "must be \"0\" or 4 characters without '^', '*' or ':'")
	}
	if q.CertNumber < 0 {
		ps.add("CertNumber", "must be >= 0")
	}
	if q.OtherInfo != "" {
		if utf8.RuneCountInString(q.OtherInfo) > 65 {
			ps.add("OtherInfo", "must be at most 65 characters")
		}
		if strings.ContainsRune(q.OtherInfo, '*') {
			ps.add("OtherInfo", "must not contain '*'")
		}
	}
	return ps.err()
}

func checkOptMonetary(ps *Problems, field, val string) {
	if val != "" && !ValidMonetary(val) {
		ps.add(field, "must be a non-negative monetary decimal")
	}
}

// Encode validates q and returns its canonical AT Portaria n.º 195/2020 '*'-delimited QR string.
func (q QRCode) Encode() (string, error) {
	if err := q.Check(); err != nil {
		return "", err
	}
	docDate, _ := normalizeQRDate(q.DocDate)
	totalTax, _ := formatQRMonetary(q.TotalTax)
	grossTotal, _ := formatQRMonetary(q.GrossTotal)

	var parts []string
	add := func(k, v string) {
		parts = append(parts, k+":"+v)
	}
	addOptMoney := func(k, v string) {
		if v != "" {
			f, _ := formatQRMonetary(v)
			add(k, f)
		}
	}

	add("A", q.IssuerNIF)
	add("B", q.CustomerNIF)
	add("C", q.CustomerCountry)
	add("D", q.DocType)
	add("E", q.DocStatus)
	add("F", docDate)
	add("G", q.DocID)
	add("H", q.ATCUD)

	prefixes := [3]string{"I", "J", "K"}
	for i, ts := range q.TaxSpaces {
		p := prefixes[i]
		add(p+"1", ts.Region)
		if ts.Region != "0" {
			addOptMoney(p+"2", ts.ExemptBase)
			addOptMoney(p+"3", ts.ReducedBase)
			addOptMoney(p+"4", ts.ReducedTax)
			addOptMoney(p+"5", ts.IntermediateBase)
			addOptMoney(p+"6", ts.IntermediateTax)
			addOptMoney(p+"7", ts.NormalBase)
			addOptMoney(p+"8", ts.NormalTax)
		}
	}

	addOptMoney("L", q.NonTaxable)
	addOptMoney("M", q.StampDuty)
	add("N", totalTax)
	add("O", grossTotal)
	addOptMoney("P", q.WithholdingTax)
	add("Q", q.Hash)
	add("R", strconv.Itoa(q.CertNumber))
	if q.OtherInfo != "" {
		add("S", q.OtherInfo)
	}
	return strings.Join(parts, "*"), nil
}

// ParseQRCode parses an AT Portaria n.º 195/2020 fiscal QR string and validates the result.
func ParseQRCode(payload string) (QRCode, error) {
	if strings.TrimSpace(payload) == "" {
		return QRCode{}, Problems{{Field: "QRCode", Message: "empty QR code payload"}}
	}
	var q QRCode
	spaces := [3]QRTaxSpace{}
	usedSpace := [3]bool{}
	seenKeys := map[string]bool{}
	hasCert := false

	for _, token := range strings.Split(payload, "*") {
		k, v, ok := strings.Cut(token, ":")
		if !ok || k == "" {
			return QRCode{}, Problems{{Field: "QRCode", Message: fmt.Sprintf("malformed field %q (expected Key:Value)", token)}}
		}
		if seenKeys[k] {
			return QRCode{}, Problems{{Field: k, Message: "duplicate QR field"}}
		}
		seenKeys[k] = true

		switch k {
		case "A":
			q.IssuerNIF = v
		case "B":
			q.CustomerNIF = v
		case "C":
			q.CustomerCountry = v
		case "D":
			q.DocType = v
		case "E":
			q.DocStatus = v
		case "F":
			q.DocDate = v
		case "G":
			q.DocID = v
		case "H":
			q.ATCUD = v
		case "L":
			q.NonTaxable = v
		case "M":
			q.StampDuty = v
		case "N":
			q.TotalTax = v
		case "O":
			q.GrossTotal = v
		case "P":
			q.WithholdingTax = v
		case "Q":
			q.Hash = v
		case "R":
			n, err := strconv.Atoi(v)
			if err != nil {
				return QRCode{}, Problems{{Field: "CertNumber", Message: "must be a non-negative integer"}}
			}
			q.CertNumber = n
			hasCert = true
		case "S":
			q.OtherInfo = v
		default:
			if len(k) == 2 && (k[0] == 'I' || k[0] == 'J' || k[0] == 'K') && k[1] >= '1' && k[1] <= '8' {
				idx := int(k[0] - 'I')
				usedSpace[idx] = true
				switch k[1] {
				case '1':
					spaces[idx].Region = v
				case '2':
					spaces[idx].ExemptBase = v
				case '3':
					spaces[idx].ReducedBase = v
				case '4':
					spaces[idx].ReducedTax = v
				case '5':
					spaces[idx].IntermediateBase = v
				case '6':
					spaces[idx].IntermediateTax = v
				case '7':
					spaces[idx].NormalBase = v
				case '8':
					spaces[idx].NormalTax = v
				}
			} else {
				return QRCode{}, Problems{{Field: k, Message: "unknown QR code field"}}
			}
		}
	}

	// Spaces must appear contiguously (I, then optionally J, then optionally K).
	if usedSpace[1] && !usedSpace[0] {
		return QRCode{}, Problems{{Field: "TaxSpaces", Message: "tax space J present without I"}}
	}
	if usedSpace[2] && (!usedSpace[0] || !usedSpace[1]) {
		return QRCode{}, Problems{{Field: "TaxSpaces", Message: "tax space K present without I and J"}}
	}
	for i := 0; i < 3; i++ {
		if usedSpace[i] {
			q.TaxSpaces = append(q.TaxSpaces, spaces[i])
		}
	}

	if !hasCert {
		var ps Problems
		if err := q.Check(); err != nil {
			if existing, ok := err.(Problems); ok {
				ps = existing
			}
		}
		ps.add("CertNumber", "field R is required")
		return QRCode{}, ps
	}
	if err := q.Check(); err != nil {
		return QRCode{}, err
	}
	return q, nil
}
