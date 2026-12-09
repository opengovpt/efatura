package efatura_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/opengovpt/efatura"
)

func TestValidNIF(t *testing.T) {
	valid := []string{
		"599999993", // AT test entity
		"999999990", // Consumidor Final
		"501442600",
		"123456789",
		"299999998",
	}
	for _, nif := range valid {
		if !efatura.ValidNIF(nif) {
			t.Errorf("ValidNIF(%q) = false, want true", nif)
		}
	}

	invalid := []string{
		"",
		"12345678",
		"1234567890",
		"599999994", // bad check digit
		"000000000", // invalid prefix
		"401234561", // 40 is not an AT prefix (only 45)
		"59999999a",
	}
	for _, nif := range invalid {
		if efatura.ValidNIF(nif) {
			t.Errorf("ValidNIF(%q) = true, want false", nif)
		}
	}
}

func TestFormatAndValidATCUD(t *testing.T) {
	got, err := efatura.FormatATCUD("JJJ12345", 1)
	if err != nil || got != "JJJ12345-1" {
		t.Fatalf("FormatATCUD = %q, %v; want JJJ12345-1", got, err)
	}
	if !efatura.ValidATCUD(got) {
		t.Fatalf("ValidATCUD(%q) = false", got)
	}

	gotZero, err := efatura.FormatATCUD("", 42)
	if err != nil || gotZero != "0-42" {
		t.Fatalf("FormatATCUD('', 42) = %q, %v; want 0-42", gotZero, err)
	}
	if !efatura.ValidATCUD(gotZero) {
		t.Fatalf("ValidATCUD(%q) = false", gotZero)
	}

	if _, err := efatura.FormatATCUD("JJJ12345", 0); err == nil {
		t.Error("FormatATCUD with seq=0 should fail")
	}
	if _, err := efatura.FormatATCUD("SHORT", 1); err == nil {
		t.Error("FormatATCUD with 5-char code should fail")
	}

	for _, bad := range []string{"", "0-0", "ABC-1", "JJJ12345-01", "JJJ12345-", "-1"} {
		if efatura.ValidATCUD(bad) {
			t.Errorf("ValidATCUD(%q) = true, want false", bad)
		}
	}
}

func TestValidators(t *testing.T) {
	if !efatura.ValidDocumentNo("FT A2026/1") || efatura.ValidDocumentNo("FTA2026/1") || efatura.ValidDocumentNo("FT A/B/1") {
		t.Error("ValidDocumentNo check failed")
	}
	if !efatura.ValidHashCharacters("0") || !efatura.ValidHashCharacters("Ab1+") || efatura.ValidHashCharacters("A^12") || efatura.ValidHashCharacters("AB") {
		t.Error("ValidHashCharacters check failed")
	}
	if !efatura.ValidDate("2026-02-28") || efatura.ValidDate("2026-02-29") || efatura.ValidDate("2026-2-8") {
		t.Error("ValidDate check failed")
	}
	if !efatura.ValidDateTime("2026-03-15T10:30:00") || !efatura.ValidDateTime("2026-03-15T10:30:00Z") || efatura.ValidDateTime("2026-03-15") {
		t.Error("ValidDateTime check failed")
	}
	if !efatura.ValidMonetary("0.00") || !efatura.ValidMonetary("12345.67") || efatura.ValidMonetary("-1.00") || efatura.ValidMonetary("1.234") {
		t.Error("ValidMonetary check failed")
	}
	if !efatura.ValidPercentage("0.00") || !efatura.ValidPercentage("23.00") || !efatura.ValidPercentage("100.00") || efatura.ValidPercentage("100.01") {
		t.Error("ValidPercentage check failed")
	}
	if !efatura.ValidTaxExemptionCode("M07") || !efatura.ValidTaxExemptionCode("M07M99") || efatura.ValidTaxExemptionCode("X07") {
		t.Error("ValidTaxExemptionCode check failed")
	}
	if !efatura.ValidTaxCountryRegion("PT") || !efatura.ValidTaxCountryRegion("PT-AC") || !efatura.ValidTaxCountryRegion("PT-MA") || efatura.ValidTaxCountryRegion("PT-XX") {
		t.Error("ValidTaxCountryRegion check failed")
	}
	if !efatura.ValidEACCode("62010") || efatura.ValidEACCode("6201") {
		t.Error("ValidEACCode check failed")
	}
}

func TestLists(t *testing.T) {
	names := efatura.ListNames()
	if len(names) < 15 {
		t.Fatalf("expected >= 15 code lists, got %d", len(names))
	}
	for _, n := range names {
		codes, ok := efatura.List(n)
		if !ok || len(codes) == 0 {
			t.Errorf("List(%q) returned empty or missing", n)
		}
	}
	if _, ok := efatura.List("nonexistent"); ok {
		t.Error("List(nonexistent) should return false")
	}
	if c, ok := efatura.Find(efatura.TaxExemptionCodes, "M07"); !ok || !strings.Contains(c.Name, "artigo 9.") {
		t.Errorf("Find M07 = %+v, %v", c, ok)
	}
}

func TestRequestCheckCatchesViolations(t *testing.T) {
	// CancelSeries requires ConfirmNotIssued=true.
	err := efatura.CancelSeriesRequest{
		Series:           "A2026",
		DocClass:         "SI",
		DocType:          "FT",
		ValidationCode:   "JJJ12345",
		Reason:           "ER",
		ConfirmNotIssued: false,
	}.Check()
	assertProblemField(t, err, "ConfirmNotIssued")

	// RegisterSeries DocClass/DocType mismatch (RC is PY, not SI).
	err = efatura.RegisterSeriesRequest{
		Series:             "A2026",
		SeriesType:         "N",
		DocClass:           "SI",
		DocType:            "RC",
		InitialSeq:         "1",
		ExpectedStartDate:  "2026-01-01",
		SoftwareCertNumber: 0,
		ProcessingMethod:   "PI",
	}.Check()
	assertProblemField(t, err, "DocType")

	// ChangeInvoiceStatus rejects status "S" (only N, A, F in NewInvoiceStatusType).
	err = efatura.ChangeInvoiceStatusRequest{
		TaxRegistrationNumber: "599999993",
		InvoiceHeader: efatura.InvoiceHeader{
			InvoiceNo:            "FT A2026/1",
			ATCUD:                "JJJ12345-1",
			InvoiceDate:          "2026-03-15",
			InvoiceType:          "FT",
			SelfBillingIndicator: 0,
			CustomerTaxID:        "999999990",
			CustomerTaxIDCountry: "PT",
		},
		InvoiceStatus: efatura.InvoiceStatus{Status: "S", Date: "2026-03-15T10:00:00"},
	}.Check()
	assertProblemField(t, err, "InvoiceStatus.Status")

	// DeleteInvoice rejects setting both Documents and DateRange, and short Reason.
	err = efatura.DeleteInvoiceRequest{
		TaxRegistrationNumber: "599999993",
		Documents: []efatura.InvoiceHeader{{
			InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1", InvoiceDate: "2026-03-15",
			InvoiceType: "FT", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
		}},
		DateRange: &efatura.DateRange{StartDate: "2026-03-01", EndDate: "2026-03-31"},
		Reason:    "too short",
	}.Check()
	assertProblemField(t, err, "Documents")
	assertProblemField(t, err, "Reason")

	// InvoiceLineSummary rejects both TotalTaxBase and Amount set.
	err = efatura.RegisterInvoiceRequest{
		AuditFileVersion:          "1.04_01",
		TaxRegistrationNumber:     "599999993",
		TaxEntity:                 "Global",
		SoftwareCertificateNumber: 0,
		InvoiceData: efatura.InvoiceData{
			InvoiceHeader: efatura.InvoiceHeader{
				InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1", InvoiceDate: "2026-03-15",
				InvoiceType: "FT", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
			},
			DocumentStatus:  efatura.InvoiceStatus{Status: "N", Date: "2026-03-15T10:00:00"},
			HashCharacters:  "0",
			SystemEntryDate: "2026-03-15T10:00:00",
			LineSummary: []efatura.InvoiceLineSummary{{
				TaxPointDate: "2026-03-15", DebitCreditIndicator: "C",
				TotalTaxBase: "10.00", Amount: "10.00",
				Tax: efatura.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00", TotalTaxAmount: "2.30"},
			}},
			DocumentTotals: efatura.DocumentTotals{TaxPayable: "2.30", NetTotal: "10.00", GrossTotal: "12.30"},
		},
	}.Check()
	assertProblemField(t, err, "InvoiceData.LineSummary[0]")
	assertProblemField(t, err, "InvoiceData.LineSummary[0].Tax")
}

func assertProblemField(t *testing.T, err error, wantField string) {
	t.Helper()
	var ps efatura.Problems
	if !errors.As(err, &ps) {
		t.Fatalf("expected Problems error, got %v", err)
	}
	for _, p := range ps {
		if p.Field == wantField {
			return
		}
	}
	t.Errorf("expected Problem on field %q, got %v", wantField, ps)
}
