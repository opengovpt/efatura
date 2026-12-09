package efatura

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
)

// fatcorews (Fatcorews.wsdl, namespace http://factemi.at.min_financas.pt/documents).
// The official schema declares elementFormDefault="qualified", so the root operation element
// carries xmlns="http://factemi.at.min_financas.pt/documents" and all child elements inherit it.

// FatcoreResponse is AT's ResponseType returned by every fatcorews operation.
// Code == 0 indicates AT accepted the request.
type FatcoreResponse struct {
	Code          int    `xml:"CodigoResposta" json:"code"`
	Message       string `xml:"Mensagem" json:"message"`
	OperationDate string `xml:"DataOperacao" json:"operationDate"`
}

// OK reports whether AT returned CodigoResposta == 0.
func (r FatcoreResponse) OK() bool { return r.Code == 0 }

type xmlFatcoreResponse struct {
	Codes         []string `xml:"CodigoResposta"`
	Message       string   `xml:"Mensagem"`
	OperationDate string   `xml:"DataOperacao"`
}

type xmlFatcoreResponseEnvelope struct {
	Responses []xmlFatcoreResponse `xml:"Response"`
}

// Channel identifies the optional CanalRegisto registration channel.
type Channel struct {
	System  string `xml:"Sistema" json:"system"`
	Version string `xml:"Versao,omitempty" json:"version,omitempty"`
}

func (ch *Channel) check(ps *Problems, prefix string) {
	if ch == nil {
		return
	}
	if !validText(ch.System, 1, 100) {
		ps.add(prefix+".System", "must be 1..100 printable characters when Channel is set")
	}
	if ch.Version != "" && !validText(ch.Version, 1, 50) {
		ps.add(prefix+".Version", "must be 1..50 printable characters")
	}
}

// OrderReference is Fatcorews.wsdl OrderReferences.
type OrderReference struct {
	OriginatingON string `xml:"OriginatingON,omitempty" json:"originatingON,omitempty"`
	OrderDate     string `xml:"OrderDate,omitempty" json:"orderDate,omitempty"`
}

func (o OrderReference) check(ps *Problems, prefix string) {
	if o.OriginatingON != "" && !validText(o.OriginatingON, 1, 60) {
		ps.add(prefix+".OriginatingON", "must be 1..60 printable characters")
	}
	if o.OrderDate != "" && !ValidDate(o.OrderDate) {
		ps.add(prefix+".OrderDate", "must be a valid YYYY-MM-DD date")
	}
}

// SourceDocumentID is Fatcorews.wsdl SourceDocumentID (used in Payment lines).
type SourceDocumentID struct {
	OriginatingON string `xml:"OriginatingON" json:"originatingON"`
	InvoiceDate   string `xml:"InvoiceDate" json:"invoiceDate"`
}

func (s SourceDocumentID) check(ps *Problems, prefix string) {
	if !validText(s.OriginatingON, 1, 60) {
		ps.add(prefix+".OriginatingON", "must be 1..60 printable characters")
	}
	if !ValidDate(s.InvoiceDate) {
		ps.add(prefix+".InvoiceDate", "must be a valid YYYY-MM-DD date")
	}
}

// Tax is Fatcorews.wsdl Tax. Exactly one of TaxPercentage or TotalTaxAmount must be set.
type Tax struct {
	TaxType          string `xml:"TaxType" json:"taxType"`
	TaxCountryRegion string `xml:"TaxCountryRegion" json:"taxCountryRegion"`
	TaxCode          string `xml:"TaxCode" json:"taxCode"`
	TaxPercentage    string `xml:"TaxPercentage,omitempty" json:"taxPercentage,omitempty"`
	TotalTaxAmount   string `xml:"TotalTaxAmount,omitempty" json:"totalTaxAmount,omitempty"`
}

func (t Tax) check(ps *Problems, prefix string) {
	if _, ok := Find(TaxTypes, t.TaxType); !ok {
		ps.add(prefix+".TaxType", "must be one of IVA, IS, NS")
	}
	if !ValidTaxCountryRegion(t.TaxCountryRegion) {
		ps.add(prefix+".TaxCountryRegion", "must be an ISO-2 country code, PT-MA or PT-AC")
	}
	if !ValidTaxCode(t.TaxCode) {
		ps.add(prefix+".TaxCode", "must be 1..10 valid TaxCode characters")
	}
	hasPct := t.TaxPercentage != ""
	hasAmt := t.TotalTaxAmount != ""
	switch {
	case hasPct && hasAmt:
		ps.add(prefix, "set either TaxPercentage or TotalTaxAmount, not both")
	case !hasPct && !hasAmt:
		ps.add(prefix, "either TaxPercentage or TotalTaxAmount is required")
	case hasPct && !ValidPercentage(t.TaxPercentage):
		ps.add(prefix+".TaxPercentage", "must be a decimal between 0.00 and 100.00")
	case hasAmt && !ValidMonetary(t.TotalTaxAmount):
		ps.add(prefix+".TotalTaxAmount", "must be a non-negative monetary decimal")
	}
}

// DocumentTotals is Fatcorews.wsdl DocumentTotals.
type DocumentTotals struct {
	TaxPayable string `xml:"TaxPayable" json:"taxPayable"`
	NetTotal   string `xml:"NetTotal" json:"netTotal"`
	GrossTotal string `xml:"GrossTotal" json:"grossTotal"`
}

func (d DocumentTotals) check(ps *Problems, prefix string) {
	if !ValidMonetary(d.TaxPayable) {
		ps.add(prefix+".TaxPayable", "must be a non-negative monetary decimal")
	}
	if !ValidMonetary(d.NetTotal) {
		ps.add(prefix+".NetTotal", "must be a non-negative monetary decimal")
	}
	if !ValidMonetary(d.GrossTotal) {
		ps.add(prefix+".GrossTotal", "must be a non-negative monetary decimal")
	}
}

// WithholdingTax is Fatcorews.wsdl WithholdingTax.
type WithholdingTax struct {
	WithholdingTaxType   string `xml:"WithholdingTaxType,omitempty" json:"withholdingTaxType,omitempty"`
	WithholdingTaxAmount string `xml:"WithholdingTaxAmount" json:"withholdingTaxAmount"`
}

func (w WithholdingTax) check(ps *Problems, prefix string) {
	if w.WithholdingTaxType != "" {
		if _, ok := Find(WithholdingTaxTypes, w.WithholdingTaxType); !ok {
			ps.add(prefix+".WithholdingTaxType", "must be one of IRS, IRC, IS")
		}
	}
	if !ValidMonetary(w.WithholdingTaxAmount) {
		ps.add(prefix+".WithholdingTaxAmount", "must be a non-negative monetary decimal")
	}
}

// DateRange is Fatcorews.wsdl DateRangeType (used in Delete* requests).
type DateRange struct {
	StartDate string `xml:"StartDate" json:"startDate"`
	EndDate   string `xml:"EndDate" json:"endDate"`
}

func (d DateRange) check(ps *Problems, prefix string) {
	if !ValidDate(d.StartDate) {
		ps.add(prefix+".StartDate", "must be a valid YYYY-MM-DD date")
	}
	if !ValidDate(d.EndDate) {
		ps.add(prefix+".EndDate", "must be a valid YYYY-MM-DD date")
	}
	if ValidDate(d.StartDate) && ValidDate(d.EndDate) && d.StartDate > d.EndDate {
		ps.add(prefix+".EndDate", "must be on or after StartDate")
	}
}

func checkCommonHeader(ps *Problems, version, auditVersion, nif, taxEntity string, certNo int) {
	if version != "" && version != EFaturaMDVersion {
		ps.add("EFaturaMDVersion", "must be "+EFaturaMDVersion)
	}
	if _, ok := Find(AuditFileVersions, auditVersion); !ok {
		ps.add("AuditFileVersion", "must be a valid SAF-T PT version (e.g. 1.04_01) or inexistente")
	}
	if !ValidNIF(nif) {
		ps.add("TaxRegistrationNumber", "must be a valid 9-digit Portuguese NIF")
	}
	if !validText(taxEntity, 1, 20) {
		ps.add("TaxEntity", "must be 1..20 printable characters (e.g. Global)")
	}
	if certNo < 0 {
		ps.add("SoftwareCertificateNumber", "must be >= 0")
	}
}

func checkVersionAndNIF(ps *Problems, version, nif string) {
	if version != "" && version != EFaturaMDVersion {
		ps.add("EFaturaMDVersion", "must be "+EFaturaMDVersion)
	}
	if !ValidNIF(nif) {
		ps.add("TaxRegistrationNumber", "must be a valid 9-digit Portuguese NIF")
	}
}

func checkDeleteReason(ps *Problems, reason string) {
	if !validText(reason, 10, 500) {
		ps.add("Reason", "must be 10..500 printable characters")
	}
}

func defaultVersion(v string) string {
	if v == "" {
		return EFaturaMDVersion
	}
	return v
}

// ---- Invoices ----

// InvoiceHeader is Fatcorews.wsdl InvoiceHeaderType.
type InvoiceHeader struct {
	InvoiceNo            string `xml:"InvoiceNo" json:"invoiceNo"`
	ATCUD                string `xml:"ATCUD" json:"atcud"`
	InvoiceDate          string `xml:"InvoiceDate" json:"invoiceDate"`
	InvoiceType          string `xml:"InvoiceType" json:"invoiceType"`
	SelfBillingIndicator int    `xml:"SelfBillingIndicator" json:"selfBillingIndicator"`
	CustomerTaxID        string `xml:"CustomerTaxID" json:"customerTaxID"`
	CustomerTaxIDCountry string `xml:"CustomerTaxIDCountry" json:"customerTaxIDCountry"`
}

func (h InvoiceHeader) check(ps *Problems, prefix string) {
	docOK := ValidDocumentNo(h.InvoiceNo)
	if !docOK {
		ps.add(prefix+".InvoiceNo", "must match '<Type> <Series>/<Number>' (1..60 chars)")
	}
	if !ValidATCUD(h.ATCUD) {
		ps.add(prefix+".ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
	} else if docOK && !atcudMatchesDocNo(h.ATCUD, h.InvoiceNo) {
		ps.add(prefix+".ATCUD", "sequence number must match the sequence number in InvoiceNo")
	}
	if !ValidDate(h.InvoiceDate) {
		ps.add(prefix+".InvoiceDate", "must be a valid YYYY-MM-DD date")
	}
	if _, ok := Find(InvoiceTypes, h.InvoiceType); !ok {
		ps.add(prefix+".InvoiceType", "must be a valid AT InvoiceType (e.g. FT, NC, ND, FS, FR)")
	}
	if !validBinaryIndicator(h.SelfBillingIndicator) {
		ps.add(prefix+".SelfBillingIndicator", "must be 0 or 1")
	}
	if !validText(h.CustomerTaxID, 1, 30) {
		ps.add(prefix+".CustomerTaxID", "must be 1..30 printable characters")
	} else if h.CustomerTaxIDCountry == "PT" && !ValidNIF(h.CustomerTaxID) {
		ps.add(prefix+".CustomerTaxID", "must be a valid 9-digit Portuguese NIF when CustomerTaxIDCountry is PT")
	}
	if !ValidTaxIDCountry(h.CustomerTaxIDCountry) {
		ps.add(prefix+".CustomerTaxIDCountry", "must be an ISO-2 country code or Desconhecido")
	}
}

// InvoiceStatus is Fatcorews.wsdl InvoiceStatus / NewInvoiceStatusType.
type InvoiceStatus struct {
	Status string `xml:"InvoiceStatus" json:"status"`
	Date   string `xml:"InvoiceStatusDate" json:"date"`
}

func (s InvoiceStatus) check(ps *Problems, prefix string, allowed []Code) {
	if _, ok := Find(allowed, s.Status); !ok {
		ps.add(prefix+".Status", "invalid invoice status")
	}
	if !ValidDateTime(s.Date) {
		ps.add(prefix+".Date", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
}

// InvoiceLineSummary is Fatcorews.wsdl InvoiceDataType.LineSummary.
// Exactly one of TotalTaxBase or Amount must be set.
type InvoiceLineSummary struct {
	OrderReferences      []OrderReference `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	TaxPointDate         string           `xml:"TaxPointDate" json:"taxPointDate"`
	References           []string         `xml:"Reference,omitempty" json:"references,omitempty"`
	DebitCreditIndicator string           `xml:"DebitCreditIndicator" json:"debitCreditIndicator"`
	TotalTaxBase         string           `xml:"TotalTaxBase,omitempty" json:"totalTaxBase,omitempty"`
	Amount               string           `xml:"Amount,omitempty" json:"amount,omitempty"`
	Tax                  Tax              `xml:"Tax" json:"tax"`
	TaxExemptionCode     string           `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
}

func (l InvoiceLineSummary) check(ps *Problems, prefix string) {
	for i, o := range l.OrderReferences {
		o.check(ps, fmt.Sprintf("%s.OrderReferences[%d]", prefix, i))
	}
	if !ValidDate(l.TaxPointDate) {
		ps.add(prefix+".TaxPointDate", "must be a valid YYYY-MM-DD date")
	}
	for i, r := range l.References {
		if !validText(r, 1, 60) {
			ps.add(fmt.Sprintf("%s.References[%d]", prefix, i), "must be 1..60 printable characters")
		}
	}
	if _, ok := Find(DebitCreditIndicators, l.DebitCreditIndicator); !ok {
		ps.add(prefix+".DebitCreditIndicator", "must be D or C")
	}
	hasBase := l.TotalTaxBase != ""
	hasAmt := l.Amount != ""
	switch {
	case hasBase && hasAmt:
		ps.add(prefix, "set either TotalTaxBase or Amount, not both")
	case !hasBase && !hasAmt:
		ps.add(prefix, "either TotalTaxBase or Amount is required")
	case hasBase && !ValidMonetary(l.TotalTaxBase):
		ps.add(prefix+".TotalTaxBase", "must be a non-negative monetary decimal")
	case hasAmt && !ValidMonetary(l.Amount):
		ps.add(prefix+".Amount", "must be a non-negative monetary decimal")
	}
	l.Tax.check(ps, prefix+".Tax")
	if l.TaxExemptionCode != "" && !ValidTaxExemptionCode(l.TaxExemptionCode) {
		ps.add(prefix+".TaxExemptionCode", "must match (M[0-9]{2})+ (e.g. M07)")
	}
}

// InvoiceData is Fatcorews.wsdl InvoiceDataType.
type InvoiceData struct {
	InvoiceHeader
	DocumentStatus         InvoiceStatus        `xml:"DocumentStatus" json:"documentStatus"`
	HashCharacters         string               `xml:"HashCharacters" json:"hashCharacters"`
	CashVATSchemeIndicator int                  `xml:"CashVATSchemeIndicator" json:"cashVATSchemeIndicator"`
	PaperLessIndicator     int                  `xml:"PaperLessIndicator" json:"paperLessIndicator"`
	EACCode                string               `xml:"EACCode,omitempty" json:"eacCode,omitempty"`
	SystemEntryDate        string               `xml:"SystemEntryDate" json:"systemEntryDate"`
	LineSummary            []InvoiceLineSummary `xml:"LineSummary" json:"lineSummary"`
	DocumentTotals         DocumentTotals       `xml:"DocumentTotals" json:"documentTotals"`
	WithholdingTax         []WithholdingTax     `xml:"WithholdingTax,omitempty" json:"withholdingTax,omitempty"`
}

func (d InvoiceData) check(ps *Problems, prefix string) {
	d.InvoiceHeader.check(ps, prefix)
	d.DocumentStatus.check(ps, prefix+".DocumentStatus", InvoiceStatuses)
	if !ValidHashCharacters(d.HashCharacters) {
		ps.add(prefix+".HashCharacters", "must be \"0\" or 4 characters without '^'")
	}
	if !validBinaryIndicator(d.CashVATSchemeIndicator) {
		ps.add(prefix+".CashVATSchemeIndicator", "must be 0 or 1")
	}
	if !validBinaryIndicator(d.PaperLessIndicator) {
		ps.add(prefix+".PaperLessIndicator", "must be 0 or 1")
	}
	if d.EACCode != "" && !ValidEACCode(d.EACCode) {
		ps.add(prefix+".EACCode", "must be 5 digits")
	}
	if !ValidDateTime(d.SystemEntryDate) {
		ps.add(prefix+".SystemEntryDate", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
	if len(d.LineSummary) == 0 {
		ps.add(prefix+".LineSummary", "at least one LineSummary is required")
	}
	for i, l := range d.LineSummary {
		l.check(ps, fmt.Sprintf("%s.LineSummary[%d]", prefix, i))
	}
	d.DocumentTotals.check(ps, prefix+".DocumentTotals")
	for i, w := range d.WithholdingTax {
		w.check(ps, fmt.Sprintf("%s.WithholdingTax[%d]", prefix, i))
	}
}

// RegisterInvoiceRequest is the input to fatcorews RegisterInvoice.
type RegisterInvoiceRequest struct {
	EFaturaMDVersion          string      `json:"eFaturaMDVersion,omitempty"`
	AuditFileVersion          string      `json:"auditFileVersion"`
	TaxRegistrationNumber     string      `json:"taxRegistrationNumber"`
	TaxEntity                 string      `json:"taxEntity"`
	SoftwareCertificateNumber int         `json:"softwareCertificateNumber"`
	InvoiceData               InvoiceData `json:"invoiceData"`
	Channel                   *Channel    `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req RegisterInvoiceRequest) Check() error {
	var ps Problems
	checkCommonHeader(&ps, req.EFaturaMDVersion, req.AuditFileVersion, req.TaxRegistrationNumber, req.TaxEntity, req.SoftwareCertificateNumber)
	req.InvoiceData.check(&ps, "InvoiceData")
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlRegisterInvoiceRequest struct {
	XMLName                   xml.Name    `xml:"RegisterInvoiceRequest"`
	Xmlns                     string      `xml:"xmlns,attr"`
	EFaturaMDVersion          string      `xml:"eFaturaMDVersion"`
	AuditFileVersion          string      `xml:"AuditFileVersion"`
	TaxRegistrationNumber     string      `xml:"TaxRegistrationNumber"`
	TaxEntity                 string      `xml:"TaxEntity"`
	SoftwareCertificateNumber int         `xml:"SoftwareCertificateNumber"`
	InvoiceData               InvoiceData `xml:"InvoiceData"`
	Channel                   *Channel    `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req RegisterInvoiceRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlRegisterInvoiceRequest{
		Xmlns:                     FatcoreNS,
		EFaturaMDVersion:          defaultVersion(req.EFaturaMDVersion),
		AuditFileVersion:          req.AuditFileVersion,
		TaxRegistrationNumber:     req.TaxRegistrationNumber,
		TaxEntity:                 req.TaxEntity,
		SoftwareCertificateNumber: req.SoftwareCertificateNumber,
		InvoiceData:               req.InvoiceData,
		Channel:                   req.Channel,
	})
}

// ChangeInvoiceStatusRequest is the input to fatcorews ChangeInvoiceStatus.
type ChangeInvoiceStatusRequest struct {
	EFaturaMDVersion      string        `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string        `json:"taxRegistrationNumber"`
	InvoiceHeader         InvoiceHeader `json:"invoiceHeader"`
	InvoiceStatus         InvoiceStatus `json:"invoiceStatus"`
	Channel               *Channel      `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req ChangeInvoiceStatusRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	req.InvoiceHeader.check(&ps, "InvoiceHeader")
	req.InvoiceStatus.check(&ps, "InvoiceStatus", NewInvoiceStatuses)
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlChangeInvoiceStatusRequest struct {
	XMLName               xml.Name      `xml:"ChangeInvoiceStatusRequest"`
	Xmlns                 string        `xml:"xmlns,attr"`
	EFaturaMDVersion      string        `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string        `xml:"TaxRegistrationNumber"`
	InvoiceHeader         InvoiceHeader `xml:"InvoiceHeader"`
	InvoiceStatus         InvoiceStatus `xml:"InvoiceStatus"`
	Channel               *Channel      `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req ChangeInvoiceStatusRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlChangeInvoiceStatusRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		InvoiceHeader:         req.InvoiceHeader,
		InvoiceStatus:         req.InvoiceStatus,
		Channel:               req.Channel,
	})
}

// DeleteInvoiceRequest is the input to fatcorews DeleteInvoice.
// Exactly one of Documents or DateRange must be set.
type DeleteInvoiceRequest struct {
	EFaturaMDVersion      string          `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string          `json:"taxRegistrationNumber"`
	Documents             []InvoiceHeader `json:"documents,omitempty"`
	DateRange             *DateRange      `json:"dateRange,omitempty"`
	Reason                string          `json:"reason"`
	Channel               *Channel        `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req DeleteInvoiceRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	hasDocs := len(req.Documents) > 0
	hasRange := req.DateRange != nil
	switch {
	case hasDocs && hasRange:
		ps.add("Documents", "set either Documents or DateRange, not both")
	case !hasDocs && !hasRange:
		ps.add("Documents", "either Documents or DateRange is required")
	case hasDocs:
		for i, d := range req.Documents {
			d.check(&ps, fmt.Sprintf("Documents[%d]", i))
		}
	case hasRange:
		req.DateRange.check(&ps, "DateRange")
	}
	checkDeleteReason(&ps, req.Reason)
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlInvoiceDocumentsList struct {
	Invoices []InvoiceHeader `xml:"invoice"`
}

type xmlDeleteInvoiceRequest struct {
	XMLName               xml.Name                 `xml:"DeleteInvoiceRequest"`
	Xmlns                 string                   `xml:"xmlns,attr"`
	EFaturaMDVersion      string                   `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string                   `xml:"TaxRegistrationNumber"`
	DocumentsList         *xmlInvoiceDocumentsList `xml:"documentsList,omitempty"`
	DateRange             *DateRange               `xml:"dateRange,omitempty"`
	Reason                string                   `xml:"reason"`
	Channel               *Channel                 `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req DeleteInvoiceRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	var list *xmlInvoiceDocumentsList
	if len(req.Documents) > 0 {
		list = &xmlInvoiceDocumentsList{Invoices: req.Documents}
	}
	return xml.Marshal(xmlDeleteInvoiceRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		DocumentsList:         list,
		DateRange:             req.DateRange,
		Reason:                req.Reason,
		Channel:               req.Channel,
	})
}

// ---- Work Documents ----

// WorkHeader is Fatcorews.wsdl WorkHeaderType.
type WorkHeader struct {
	DocumentNumber       string `xml:"DocumentNumber" json:"documentNumber"`
	ATCUD                string `xml:"ATCUD" json:"atcud"`
	WorkDate             string `xml:"WorkDate" json:"workDate"`
	WorkType             string `xml:"WorkType" json:"workType"`
	CustomerTaxID        string `xml:"CustomerTaxID" json:"customerTaxID"`
	CustomerTaxIDCountry string `xml:"CustomerTaxIDCountry" json:"customerTaxIDCountry"`
}

func (h WorkHeader) check(ps *Problems, prefix string) {
	docOK := ValidDocumentNo(h.DocumentNumber)
	if !docOK {
		ps.add(prefix+".DocumentNumber", "must match '<Type> <Series>/<Number>' (1..60 chars)")
	}
	if !ValidATCUD(h.ATCUD) {
		ps.add(prefix+".ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
	} else if docOK && !atcudMatchesDocNo(h.ATCUD, h.DocumentNumber) {
		ps.add(prefix+".ATCUD", "sequence number must match the sequence number in DocumentNumber")
	}
	if !ValidDate(h.WorkDate) {
		ps.add(prefix+".WorkDate", "must be a valid YYYY-MM-DD date")
	}
	if _, ok := Find(WorkTypes, h.WorkType); !ok {
		ps.add(prefix+".WorkType", "must be a valid AT WorkType (e.g. OR, PF, FO, NE)")
	}
	if !validText(h.CustomerTaxID, 1, 30) {
		ps.add(prefix+".CustomerTaxID", "must be 1..30 printable characters")
	} else if h.CustomerTaxIDCountry == "PT" && !ValidNIF(h.CustomerTaxID) {
		ps.add(prefix+".CustomerTaxID", "must be a valid 9-digit Portuguese NIF when CustomerTaxIDCountry is PT")
	}
	if !ValidTaxIDCountry(h.CustomerTaxIDCountry) {
		ps.add(prefix+".CustomerTaxIDCountry", "must be an ISO-2 country code or Desconhecido")
	}
}

// WorkStatus is Fatcorews.wsdl WorkStatus / NewWorkStatusType.
type WorkStatus struct {
	Status string `xml:"WorkStatus" json:"status"`
	Date   string `xml:"WorkStatusDate" json:"date"`
}

func (s WorkStatus) check(ps *Problems, prefix string) {
	if _, ok := Find(WorkStatuses, s.Status); !ok {
		ps.add(prefix+".Status", "must be one of N, A, F")
	}
	if !ValidDateTime(s.Date) {
		ps.add(prefix+".Date", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
}

// WorkLineSummary is Fatcorews.wsdl WorkDataType.LineSummary.
type WorkLineSummary struct {
	OrderReferences      []OrderReference `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	TaxPointDate         string           `xml:"TaxPointDate" json:"taxPointDate"`
	References           []string         `xml:"Reference,omitempty" json:"references,omitempty"`
	DebitCreditIndicator string           `xml:"DebitCreditIndicator" json:"debitCreditIndicator"`
	TotalTaxBase         string           `xml:"TotalTaxBase,omitempty" json:"totalTaxBase,omitempty"`
	Amount               string           `xml:"Amount,omitempty" json:"amount,omitempty"`
	Tax                  *Tax             `xml:"Tax,omitempty" json:"tax,omitempty"`
	TaxExemptionCode     string           `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
}

func (l WorkLineSummary) check(ps *Problems, prefix string) {
	for i, o := range l.OrderReferences {
		o.check(ps, fmt.Sprintf("%s.OrderReferences[%d]", prefix, i))
	}
	if !ValidDate(l.TaxPointDate) {
		ps.add(prefix+".TaxPointDate", "must be a valid YYYY-MM-DD date")
	}
	for i, r := range l.References {
		if !validText(r, 1, 60) {
			ps.add(fmt.Sprintf("%s.References[%d]", prefix, i), "must be 1..60 printable characters")
		}
	}
	if _, ok := Find(DebitCreditIndicators, l.DebitCreditIndicator); !ok {
		ps.add(prefix+".DebitCreditIndicator", "must be D or C")
	}
	hasBase := l.TotalTaxBase != ""
	hasAmt := l.Amount != ""
	switch {
	case hasBase && hasAmt:
		ps.add(prefix, "set either TotalTaxBase or Amount, not both")
	case !hasBase && !hasAmt:
		ps.add(prefix, "either TotalTaxBase or Amount is required")
	case hasBase && !ValidMonetary(l.TotalTaxBase):
		ps.add(prefix+".TotalTaxBase", "must be a non-negative monetary decimal")
	case hasAmt && !ValidMonetary(l.Amount):
		ps.add(prefix+".Amount", "must be a non-negative monetary decimal")
	}
	if l.Tax != nil {
		l.Tax.check(ps, prefix+".Tax")
	}
	if l.TaxExemptionCode != "" && !ValidTaxExemptionCode(l.TaxExemptionCode) {
		ps.add(prefix+".TaxExemptionCode", "must match (M[0-9]{2})+")
	}
}

// WorkData is Fatcorews.wsdl WorkDataType.
type WorkData struct {
	WorkHeader
	DocumentStatus  WorkStatus        `xml:"DocumentStatus" json:"documentStatus"`
	HashCharacters  string            `xml:"HashCharacters" json:"hashCharacters"`
	EACCode         string            `xml:"EACCode,omitempty" json:"eacCode,omitempty"`
	SystemEntryDate string            `xml:"SystemEntryDate" json:"systemEntryDate"`
	LineSummary     []WorkLineSummary `xml:"LineSummary" json:"lineSummary"`
	DocumentTotals  DocumentTotals    `xml:"DocumentTotals" json:"documentTotals"`
}

func (d WorkData) check(ps *Problems, prefix string) {
	d.WorkHeader.check(ps, prefix)
	d.DocumentStatus.check(ps, prefix+".DocumentStatus")
	if !ValidHashCharacters(d.HashCharacters) {
		ps.add(prefix+".HashCharacters", "must be \"0\" or 4 characters without '^'")
	}
	if d.EACCode != "" && !ValidEACCode(d.EACCode) {
		ps.add(prefix+".EACCode", "must be 5 digits")
	}
	if !ValidDateTime(d.SystemEntryDate) {
		ps.add(prefix+".SystemEntryDate", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
	if len(d.LineSummary) == 0 {
		ps.add(prefix+".LineSummary", "at least one LineSummary is required")
	}
	for i, l := range d.LineSummary {
		l.check(ps, fmt.Sprintf("%s.LineSummary[%d]", prefix, i))
	}
	d.DocumentTotals.check(ps, prefix+".DocumentTotals")
}

// RegisterWorkRequest is the input to fatcorews RegisterWork.
type RegisterWorkRequest struct {
	EFaturaMDVersion          string   `json:"eFaturaMDVersion,omitempty"`
	AuditFileVersion          string   `json:"auditFileVersion"`
	TaxRegistrationNumber     string   `json:"taxRegistrationNumber"`
	TaxEntity                 string   `json:"taxEntity"`
	SoftwareCertificateNumber int      `json:"softwareCertificateNumber"`
	WorkData                  WorkData `json:"workData"`
	Channel                   *Channel `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req RegisterWorkRequest) Check() error {
	var ps Problems
	checkCommonHeader(&ps, req.EFaturaMDVersion, req.AuditFileVersion, req.TaxRegistrationNumber, req.TaxEntity, req.SoftwareCertificateNumber)
	req.WorkData.check(&ps, "WorkData")
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlRegisterWorkRequest struct {
	XMLName                   xml.Name `xml:"RegisterWorkRequest"`
	Xmlns                     string   `xml:"xmlns,attr"`
	EFaturaMDVersion          string   `xml:"eFaturaMDVersion"`
	AuditFileVersion          string   `xml:"AuditFileVersion"`
	TaxRegistrationNumber     string   `xml:"TaxRegistrationNumber"`
	TaxEntity                 string   `xml:"TaxEntity"`
	SoftwareCertificateNumber int      `xml:"SoftwareCertificateNumber"`
	WorkData                  WorkData `xml:"WorkData"`
	Channel                   *Channel `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req RegisterWorkRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlRegisterWorkRequest{
		Xmlns:                     FatcoreNS,
		EFaturaMDVersion:          defaultVersion(req.EFaturaMDVersion),
		AuditFileVersion:          req.AuditFileVersion,
		TaxRegistrationNumber:     req.TaxRegistrationNumber,
		TaxEntity:                 req.TaxEntity,
		SoftwareCertificateNumber: req.SoftwareCertificateNumber,
		WorkData:                  req.WorkData,
		Channel:                   req.Channel,
	})
}

// ChangeWorkStatusRequest is the input to fatcorews ChangeWorkStatus.
type ChangeWorkStatusRequest struct {
	EFaturaMDVersion      string     `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string     `json:"taxRegistrationNumber"`
	WorkHeader            WorkHeader `json:"workHeader"`
	WorkStatus            WorkStatus `json:"workStatus"`
	Channel               *Channel   `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req ChangeWorkStatusRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	req.WorkHeader.check(&ps, "WorkHeader")
	req.WorkStatus.check(&ps, "WorkStatus")
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlChangeWorkStatusRequest struct {
	XMLName               xml.Name   `xml:"ChangeWorkStatusRequest"`
	Xmlns                 string     `xml:"xmlns,attr"`
	EFaturaMDVersion      string     `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string     `xml:"TaxRegistrationNumber"`
	WorkHeader            WorkHeader `xml:"WorkHeader"`
	WorkStatus            WorkStatus `xml:"WorkStatus"`
	Channel               *Channel   `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req ChangeWorkStatusRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlChangeWorkStatusRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		WorkHeader:            req.WorkHeader,
		WorkStatus:            req.WorkStatus,
		Channel:               req.Channel,
	})
}

// DeleteWorkRequest is the input to fatcorews DeleteWork.
type DeleteWorkRequest struct {
	EFaturaMDVersion      string       `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string       `json:"taxRegistrationNumber"`
	Documents             []WorkHeader `json:"documents,omitempty"`
	DateRange             *DateRange   `json:"dateRange,omitempty"`
	Reason                string       `json:"reason"`
	Channel               *Channel     `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req DeleteWorkRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	hasDocs := len(req.Documents) > 0
	hasRange := req.DateRange != nil
	switch {
	case hasDocs && hasRange:
		ps.add("Documents", "set either Documents or DateRange, not both")
	case !hasDocs && !hasRange:
		ps.add("Documents", "either Documents or DateRange is required")
	case hasDocs:
		for i, d := range req.Documents {
			d.check(&ps, fmt.Sprintf("Documents[%d]", i))
		}
	case hasRange:
		req.DateRange.check(&ps, "DateRange")
	}
	checkDeleteReason(&ps, req.Reason)
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlWorkDocumentsList struct {
	Works []WorkHeader `xml:"work"`
}

type xmlDeleteWorkRequest struct {
	XMLName               xml.Name              `xml:"DeleteWorkRequest"`
	Xmlns                 string                `xml:"xmlns,attr"`
	EFaturaMDVersion      string                `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string                `xml:"TaxRegistrationNumber"`
	DocumentsList         *xmlWorkDocumentsList `xml:"documentsList,omitempty"`
	DateRange             *DateRange            `xml:"dateRange,omitempty"`
	Reason                string                `xml:"reason"`
	Channel               *Channel              `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req DeleteWorkRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	var list *xmlWorkDocumentsList
	if len(req.Documents) > 0 {
		list = &xmlWorkDocumentsList{Works: req.Documents}
	}
	return xml.Marshal(xmlDeleteWorkRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		DocumentsList:         list,
		DateRange:             req.DateRange,
		Reason:                req.Reason,
		Channel:               req.Channel,
	})
}

// ---- Payments (IVA de Caixa) ----

// PaymentHeader is Fatcorews.wsdl PaymentHeaderType.
type PaymentHeader struct {
	PaymentRefNo         string `xml:"PaymentRefNo" json:"paymentRefNo"`
	ATCUD                string `xml:"ATCUD" json:"atcud"`
	TransactionDate      string `xml:"TransactionDate" json:"transactionDate"`
	PaymentType          string `xml:"PaymentType" json:"paymentType"`
	CustomerTaxID        string `xml:"CustomerTaxID" json:"customerTaxID"`
	CustomerTaxIDCountry string `xml:"CustomerTaxIDCountry" json:"customerTaxIDCountry"`
}

func (h PaymentHeader) check(ps *Problems, prefix string) {
	docOK := ValidDocumentNo(h.PaymentRefNo)
	if !docOK {
		ps.add(prefix+".PaymentRefNo", "must match '<Type> <Series>/<Number>' (1..60 chars)")
	}
	if !ValidATCUD(h.ATCUD) {
		ps.add(prefix+".ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
	} else if docOK && !atcudMatchesDocNo(h.ATCUD, h.PaymentRefNo) {
		ps.add(prefix+".ATCUD", "sequence number must match the sequence number in PaymentRefNo")
	}
	if !ValidDate(h.TransactionDate) {
		ps.add(prefix+".TransactionDate", "must be a valid YYYY-MM-DD date")
	}
	if _, ok := Find(PaymentTypes, h.PaymentType); !ok {
		ps.add(prefix+".PaymentType", "must be RC")
	}
	if !validText(h.CustomerTaxID, 1, 30) {
		ps.add(prefix+".CustomerTaxID", "must be 1..30 printable characters")
	} else if h.CustomerTaxIDCountry == "PT" && !ValidNIF(h.CustomerTaxID) {
		ps.add(prefix+".CustomerTaxID", "must be a valid 9-digit Portuguese NIF when CustomerTaxIDCountry is PT")
	}
	if !ValidTaxIDCountry(h.CustomerTaxIDCountry) {
		ps.add(prefix+".CustomerTaxIDCountry", "must be an ISO-2 country code or Desconhecido")
	}
}

// PaymentStatus is Fatcorews.wsdl PaymentStatus / NewPaymentStatusType.
type PaymentStatus struct {
	Status string `xml:"PaymentStatus" json:"status"`
	Date   string `xml:"PaymentStatusDate" json:"date"`
}

func (s PaymentStatus) check(ps *Problems, prefix string) {
	if _, ok := Find(PaymentStatuses, s.Status); !ok {
		ps.add(prefix+".Status", "must be N or A")
	}
	if !ValidDateTime(s.Date) {
		ps.add(prefix+".Date", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
}

// PaymentLineSummary is Fatcorews.wsdl PaymentDataType.LineSummary.
type PaymentLineSummary struct {
	SourceDocumentID     []SourceDocumentID `xml:"SourceDocumentID" json:"sourceDocumentID"`
	SettlementAmount     string             `xml:"SettlementAmount,omitempty" json:"settlementAmount,omitempty"`
	DebitCreditIndicator string             `xml:"DebitCreditIndicator" json:"debitCreditIndicator"`
	Amount               string             `xml:"Amount" json:"amount"`
	Tax                  *Tax               `xml:"Tax,omitempty" json:"tax,omitempty"`
	TaxExemptionCode     string             `xml:"TaxExemptionCode,omitempty" json:"taxExemptionCode,omitempty"`
}

func (l PaymentLineSummary) check(ps *Problems, prefix string) {
	if len(l.SourceDocumentID) == 0 {
		ps.add(prefix+".SourceDocumentID", "at least one SourceDocumentID is required")
	}
	for i, s := range l.SourceDocumentID {
		s.check(ps, fmt.Sprintf("%s.SourceDocumentID[%d]", prefix, i))
	}
	if l.SettlementAmount != "" && !ValidMonetary(l.SettlementAmount) {
		ps.add(prefix+".SettlementAmount", "must be a non-negative monetary decimal")
	}
	if _, ok := Find(DebitCreditIndicators, l.DebitCreditIndicator); !ok {
		ps.add(prefix+".DebitCreditIndicator", "must be D or C")
	}
	if !ValidMonetary(l.Amount) {
		ps.add(prefix+".Amount", "must be a non-negative monetary decimal")
	}
	if l.Tax != nil {
		l.Tax.check(ps, prefix+".Tax")
	}
	if l.TaxExemptionCode != "" && !ValidTaxExemptionCode(l.TaxExemptionCode) {
		ps.add(prefix+".TaxExemptionCode", "must match (M[0-9]{2})+")
	}
}

// PaymentData is Fatcorews.wsdl PaymentDataType.
type PaymentData struct {
	PaymentHeader
	DocumentStatus  PaymentStatus        `xml:"DocumentStatus" json:"documentStatus"`
	SystemEntryDate string               `xml:"SystemEntryDate" json:"systemEntryDate"`
	LineSummary     []PaymentLineSummary `xml:"LineSummary" json:"lineSummary"`
	DocumentTotals  DocumentTotals       `xml:"DocumentTotals" json:"documentTotals"`
	WithholdingTax  []WithholdingTax     `xml:"WithholdingTax,omitempty" json:"withholdingTax,omitempty"`
}

func (d PaymentData) check(ps *Problems, prefix string) {
	d.PaymentHeader.check(ps, prefix)
	d.DocumentStatus.check(ps, prefix+".DocumentStatus")
	if !ValidDateTime(d.SystemEntryDate) {
		ps.add(prefix+".SystemEntryDate", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
	if len(d.LineSummary) == 0 {
		ps.add(prefix+".LineSummary", "at least one LineSummary is required")
	}
	for i, l := range d.LineSummary {
		l.check(ps, fmt.Sprintf("%s.LineSummary[%d]", prefix, i))
	}
	d.DocumentTotals.check(ps, prefix+".DocumentTotals")
	for i, w := range d.WithholdingTax {
		w.check(ps, fmt.Sprintf("%s.WithholdingTax[%d]", prefix, i))
	}
}

// RegisterPaymentRequest is the input to fatcorews RegisterPayment.
type RegisterPaymentRequest struct {
	EFaturaMDVersion          string      `json:"eFaturaMDVersion,omitempty"`
	AuditFileVersion          string      `json:"auditFileVersion"`
	TaxRegistrationNumber     string      `json:"taxRegistrationNumber"`
	TaxEntity                 string      `json:"taxEntity"`
	SoftwareCertificateNumber int         `json:"softwareCertificateNumber"`
	PaymentData               PaymentData `json:"paymentData"`
	Channel                   *Channel    `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req RegisterPaymentRequest) Check() error {
	var ps Problems
	checkCommonHeader(&ps, req.EFaturaMDVersion, req.AuditFileVersion, req.TaxRegistrationNumber, req.TaxEntity, req.SoftwareCertificateNumber)
	req.PaymentData.check(&ps, "PaymentData")
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlRegisterPaymentRequest struct {
	XMLName                   xml.Name    `xml:"RegisterPaymentRequest"`
	Xmlns                     string      `xml:"xmlns,attr"`
	EFaturaMDVersion          string      `xml:"eFaturaMDVersion"`
	AuditFileVersion          string      `xml:"AuditFileVersion"`
	TaxRegistrationNumber     string      `xml:"TaxRegistrationNumber"`
	TaxEntity                 string      `xml:"TaxEntity"`
	SoftwareCertificateNumber int         `xml:"SoftwareCertificateNumber"`
	PaymentData               PaymentData `xml:"PaymentData"`
	Channel                   *Channel    `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req RegisterPaymentRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlRegisterPaymentRequest{
		Xmlns:                     FatcoreNS,
		EFaturaMDVersion:          defaultVersion(req.EFaturaMDVersion),
		AuditFileVersion:          req.AuditFileVersion,
		TaxRegistrationNumber:     req.TaxRegistrationNumber,
		TaxEntity:                 req.TaxEntity,
		SoftwareCertificateNumber: req.SoftwareCertificateNumber,
		PaymentData:               req.PaymentData,
		Channel:                   req.Channel,
	})
}

// ChangePaymentStatusRequest is the input to fatcorews ChangePaymentStatus.
type ChangePaymentStatusRequest struct {
	EFaturaMDVersion      string        `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string        `json:"taxRegistrationNumber"`
	PaymentHeader         PaymentHeader `json:"paymentHeader"`
	PaymentStatus         PaymentStatus `json:"paymentStatus"`
	Channel               *Channel      `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req ChangePaymentStatusRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	req.PaymentHeader.check(&ps, "PaymentHeader")
	req.PaymentStatus.check(&ps, "PaymentStatus")
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlChangePaymentStatusRequest struct {
	XMLName               xml.Name      `xml:"ChangePaymentStatusRequest"`
	Xmlns                 string        `xml:"xmlns,attr"`
	EFaturaMDVersion      string        `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string        `xml:"TaxRegistrationNumber"`
	PaymentHeader         PaymentHeader `xml:"PaymentHeader"`
	PaymentStatus         PaymentStatus `xml:"PaymentStatus"`
	Channel               *Channel      `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req ChangePaymentStatusRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlChangePaymentStatusRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		PaymentHeader:         req.PaymentHeader,
		PaymentStatus:         req.PaymentStatus,
		Channel:               req.Channel,
	})
}

// DeletePaymentRequest is the input to fatcorews DeletePayment.
type DeletePaymentRequest struct {
	EFaturaMDVersion      string          `json:"eFaturaMDVersion,omitempty"`
	TaxRegistrationNumber string          `json:"taxRegistrationNumber"`
	Documents             []PaymentHeader `json:"documents,omitempty"`
	DateRange             *DateRange      `json:"dateRange,omitempty"`
	Reason                string          `json:"reason"`
	Channel               *Channel        `json:"channel,omitempty"`
}

// Check validates req against Fatcorews.wsdl.
func (req DeletePaymentRequest) Check() error {
	var ps Problems
	checkVersionAndNIF(&ps, req.EFaturaMDVersion, req.TaxRegistrationNumber)
	hasDocs := len(req.Documents) > 0
	hasRange := req.DateRange != nil
	switch {
	case hasDocs && hasRange:
		ps.add("Documents", "set either Documents or DateRange, not both")
	case !hasDocs && !hasRange:
		ps.add("Documents", "either Documents or DateRange is required")
	case hasDocs:
		for i, d := range req.Documents {
			d.check(&ps, fmt.Sprintf("Documents[%d]", i))
		}
	case hasRange:
		req.DateRange.check(&ps, "DateRange")
	}
	checkDeleteReason(&ps, req.Reason)
	req.Channel.check(&ps, "Channel")
	return ps.err()
}

type xmlPaymentDocumentsList struct {
	Payments []PaymentHeader `xml:"payment"`
}

type xmlDeletePaymentRequest struct {
	XMLName               xml.Name                 `xml:"DeletePaymentRequest"`
	Xmlns                 string                   `xml:"xmlns,attr"`
	EFaturaMDVersion      string                   `xml:"eFaturaMDVersion"`
	TaxRegistrationNumber string                   `xml:"TaxRegistrationNumber"`
	DocumentsList         *xmlPaymentDocumentsList `xml:"documentsList,omitempty"`
	DateRange             *DateRange               `xml:"dateRange,omitempty"`
	Reason                string                   `xml:"reason"`
	Channel               *Channel                 `xml:"CanalRegisto,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req DeletePaymentRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	var list *xmlPaymentDocumentsList
	if len(req.Documents) > 0 {
		list = &xmlPaymentDocumentsList{Payments: req.Documents}
	}
	return xml.Marshal(xmlDeletePaymentRequest{
		Xmlns:                 FatcoreNS,
		EFaturaMDVersion:      defaultVersion(req.EFaturaMDVersion),
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		DocumentsList:         list,
		DateRange:             req.DateRange,
		Reason:                req.Reason,
		Channel:               req.Channel,
	})
}

// ---- Client methods for all 9 fatcorews operations ----

var fatcoreRespElems = map[string]string{
	"RegisterInvoice":     "RegisterInvoiceResponse",
	"ChangeInvoiceStatus": "ChangeInvoiceStatusResponse",
	"DeleteInvoice":       "DeleteInvoiceResponse",
	"RegisterWork":        "RegisterWorkResponse",
	"ChangeWorkStatus":    "ChangeWorkStatusResponse",
	"DeleteWork":          "DeleteWorkResponse",
	"RegisterPayment":     "RegisterPaymentResponse",
	"ChangePaymentStatus": "ChangePaymentStatusResponse",
	"DeletePayment":       "DeletePaymentResponse",
}

// SendFatcoreXML sends a pre-marshaled fatcorews SOAP Body XML directly to AT without re-marshaling,
// failing closed if the expected response element, <Response>, or <CodigoResposta> is missing.
func (c *Client) SendFatcoreXML(ctx context.Context, opName string, body []byte) (FatcoreResponse, error) {
	wantElem, ok := fatcoreRespElems[opName]
	if !ok {
		return FatcoreResponse{}, fmt.Errorf("efatura: unknown fatcorews operation %q", opName)
	}
	var out xmlFatcoreResponseEnvelope
	if err := c.call(ctx, c.fatcoreURL, "", wantElem, body, &out); err != nil {
		return FatcoreResponse{}, err
	}
	if len(out.Responses) == 0 {
		return FatcoreResponse{}, errors.New("efatura: AT fatcorews response missing <Response>")
	}
	if len(out.Responses) > 1 {
		return FatcoreResponse{}, errors.New("efatura: AT fatcorews response has duplicate <Response>")
	}
	resp := out.Responses[0]
	code, err := parseRequiredSingleXMLInt(resp.Codes, "CodigoResposta")
	if err != nil {
		return FatcoreResponse{}, err
	}
	return FatcoreResponse{
		Code:          code,
		Message:       resp.Message,
		OperationDate: resp.OperationDate,
	}, nil
}

// RegisterInvoice submits an invoice to AT fatcorews.
func (c *Client) RegisterInvoice(ctx context.Context, req RegisterInvoiceRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "RegisterInvoice", body)
}

// ChangeInvoiceStatus updates the status of a previously submitted invoice in AT fatcorews.
func (c *Client) ChangeInvoiceStatus(ctx context.Context, req ChangeInvoiceStatusRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "ChangeInvoiceStatus", body)
}

// DeleteInvoice deletes previously submitted invoice(s) in AT fatcorews.
func (c *Client) DeleteInvoice(ctx context.Context, req DeleteInvoiceRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "DeleteInvoice", body)
}

// RegisterWork submits a work/conference document to AT fatcorews.
func (c *Client) RegisterWork(ctx context.Context, req RegisterWorkRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "RegisterWork", body)
}

// ChangeWorkStatus updates the status of a previously submitted work document in AT fatcorews.
func (c *Client) ChangeWorkStatus(ctx context.Context, req ChangeWorkStatusRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "ChangeWorkStatus", body)
}

// DeleteWork deletes previously submitted work document(s) in AT fatcorews.
func (c *Client) DeleteWork(ctx context.Context, req DeleteWorkRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "DeleteWork", body)
}

// RegisterPayment submits a cash-VAT payment receipt to AT fatcorews.
func (c *Client) RegisterPayment(ctx context.Context, req RegisterPaymentRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "RegisterPayment", body)
}

// ChangePaymentStatus updates the status of a previously submitted payment receipt in AT fatcorews.
func (c *Client) ChangePaymentStatus(ctx context.Context, req ChangePaymentStatusRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "ChangePaymentStatus", body)
}

// DeletePayment deletes previously submitted payment receipt(s) in AT fatcorews.
func (c *Client) DeletePayment(ctx context.Context, req DeletePaymentRequest) (FatcoreResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return FatcoreResponse{}, err
	}
	return c.SendFatcoreXML(ctx, "DeletePayment", body)
}
