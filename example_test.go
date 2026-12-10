package efatura_test

import (
	"fmt"
	"log"
	"strings"

	"github.com/opengovpt/efatura"
)

func ExampleFormatATCUD() {
	atcud, err := efatura.FormatATCUD("JJJ12345", 42)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(atcud)
	fmt.Println(efatura.ValidATCUD(atcud))
	// Output:
	// JJJ12345-42
	// true
}

func ExampleQRCode_Encode() {
	qr := efatura.QRCode{
		IssuerNIF:       "599999993",
		CustomerNIF:     efatura.ConsumidorFinal,
		CustomerCountry: "PT",
		DocType:         "FT",
		DocStatus:       "N",
		DocDate:         "2026-03-15",
		DocID:           "FT A2026/1",
		ATCUD:           "JJJ12345-1",
		TaxSpaces: []efatura.QRTaxSpace{{
			Region:     "PT",
			NormalBase: "100.00",
			NormalTax:  "23.00",
		}},
		TotalTax:   "23.00",
		GrossTotal: "123.00",
		Hash:       "AbCd",
		CertNumber: 1234,
	}
	payload, err := qr.Encode()
	if err != nil {
		log.Fatal(err)
	}
	parsed, err := efatura.ParseQRCode(payload)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(payload)
	fmt.Printf("parsed doc=%s gross=%s\n", parsed.DocID, parsed.GrossTotal)
	// Output:
	// A:599999993*B:999999990*C:PT*D:FT*E:N*F:20260315*G:FT A2026/1*H:JJJ12345-1*I1:PT*I7:100.00*I8:23.00*N:23.00*O:123.00*Q:AbCd*R:1234
	// parsed doc=FT A2026/1 gross=123.00
}

func ExampleRegisterSeriesRequest_MarshalXMLBody() {
	req := efatura.RegisterSeriesRequest{
		Series:             "A2026",
		SeriesType:         "N",
		DocClass:           "SI",
		DocType:            "FT",
		InitialSeq:         "1",
		ExpectedStartDate:  "2026-01-01",
		SoftwareCertNumber: 1234,
		ProcessingMethod:   "PI",
	}
	xmlBody, err := req.MarshalXMLBody()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(strings.Contains(string(xmlBody), "<serie>A2026</serie>"))
	// Output:
	// true
}

func ExampleValidNIF() {
	fmt.Println(efatura.ValidNIF("599999993"))
	fmt.Println(efatura.ValidNIF("123456780"))
	// Output:
	// true
	// false
}
