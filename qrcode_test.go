package efatura_test

import (
	"testing"

	"github.com/opengovpt/efatura"
)

func TestQRCodeEncodeAndParse(t *testing.T) {
	qr := efatura.QRCode{
		IssuerNIF:       "599999993",
		CustomerNIF:     efatura.ConsumidorFinal,
		CustomerCountry: "PT",
		DocType:         "FT",
		DocStatus:       "N",
		DocDate:         "2026-03-15",
		DocID:           "FT A2026/1",
		ATCUD:           "JJJ12345-1",
		TaxSpaces: []efatura.QRTaxSpace{
			{
				Region:     "PT",
				ExemptBase: "50",
				NormalBase: "100.0",
				NormalTax:  "23.00",
			},
			{
				Region:      "PT-MA",
				ReducedBase: "20.00",
				ReducedTax:  "1.00",
			},
		},
		TotalTax:   "24.00",
		GrossTotal: "194.00",
		Hash:       "AbCd",
		CertNumber: 1234,
		OtherInfo:  "MB:12345;REF:999",
	}

	got, err := qr.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := "A:599999993*B:999999990*C:PT*D:FT*E:N*F:20260315*G:FT A2026/1*H:JJJ12345-1*" +
		"I1:PT*I2:50.00*I7:100.00*I8:23.00*J1:PT-MA*J3:20.00*J4:1.00*N:24.00*O:194.00*Q:AbCd*R:1234*S:MB:12345;REF:999"
	if got != want {
		t.Fatalf("Encode:\n got: %s\nwant: %s", got, want)
	}

	parsed, err := efatura.ParseQRCode(got)
	if err != nil {
		t.Fatalf("ParseQRCode: %v", err)
	}
	reencoded, err := parsed.Encode()
	if err != nil {
		t.Fatalf("re-Encode: %v", err)
	}
	if reencoded != want {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", reencoded, want)
	}
}

func TestQRCodeRegionZero(t *testing.T) {
	qr := efatura.QRCode{
		IssuerNIF:       "599999993",
		CustomerNIF:     "999999990",
		CustomerCountry: "PT",
		DocType:         "FT",
		DocStatus:       "N",
		DocDate:         "20260315",
		DocID:           "FT A2026/2",
		ATCUD:           "0-2",
		TaxSpaces:       []efatura.QRTaxSpace{{Region: "0"}},
		NonTaxable:      "100.00",
		TotalTax:        "0.00",
		GrossTotal:      "100.00",
		Hash:            "0",
		CertNumber:      0,
	}
	s, err := qr.Encode()
	if err != nil {
		t.Fatalf("Encode region 0: %v", err)
	}
	if _, err := efatura.ParseQRCode(s); err != nil {
		t.Fatalf("ParseQRCode region 0: %v", err)
	}
}

func TestQRCodeRejectsInvalid(t *testing.T) {
	cases := []string{
		"",
		"A:599999993*A:599999993", // duplicate key
		"A:599999993*B:999999990*C:PT*D:FT*E:N*F:20260315*G:FT A/1*H:0-1*J1:PT*N:0.00*O:0.00*Q:0*R:0", // J without I
		"A:599999993*B:999999990*C:PT*D:FT*E:N*F:20260315*G:FT A/1*H:0-1*I1:PT*N:0.00*O:0.00*Q:0",     // missing R
		"A:599999993*B:999999990*C:PT*D:FT*E:N*F:20260315*G:FT A/1*H:0-1*I1:PT*Z:bad*N:0.00*O:0.00*Q:0*R:0",
	}
	for _, payload := range cases {
		if _, err := efatura.ParseQRCode(payload); err == nil {
			t.Errorf("ParseQRCode(%q) succeeded, want error", payload)
		}
	}
}
