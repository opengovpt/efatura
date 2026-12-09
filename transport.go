package efatura

import (
	"context"
	"encoding/xml"
	"fmt"
	"unicode/utf8"
)

// DocumentosTransporte (documentosTransporte.wsdl, namespace
// https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/).
// Like SeriesWS, the schema omits elementFormDefault so child elements are unqualified while the
// root element envioDocumentoTransporteRequestElem carries the target namespace.

// AddressPT is documentosTransporte.wsdl AddressStructurePT.
// Note: the official WSDL spells the first element "Addressdetail" with a lowercase 'd'.
type AddressPT struct {
	AddressDetail string `xml:"Addressdetail,omitempty" json:"addressDetail,omitempty"`
	City          string `xml:"City,omitempty" json:"city,omitempty"`
	PostalCode    string `xml:"PostalCode,omitempty" json:"postalCode,omitempty"`
	Country       string `xml:"Country,omitempty" json:"country,omitempty"`
}

func (a AddressPT) check(ps *Problems, prefix string) {
	if a.AddressDetail != "" && utf8.RuneCountInString(a.AddressDetail) > 210 {
		ps.add(prefix+".AddressDetail", "must be 1..210 characters")
	}
	if a.City != "" && utf8.RuneCountInString(a.City) > 50 {
		ps.add(prefix+".City", "must be 1..50 characters")
	}
	if a.PostalCode != "" && !ValidPostalCodePT(a.PostalCode) {
		ps.add(prefix+".PostalCode", "must match NNNN-NNN (e.g. 1250-096)")
	}
	if a.Country != "" && a.Country != "PT" {
		ps.add(prefix+".Country", "must be PT when set")
	}
}

// TransportOrderReference is documentosTransporte.wsdl OrderReferences.
type TransportOrderReference struct {
	OriginatingON string `xml:"OriginatingON,omitempty" json:"originatingON,omitempty"`
}

// TransportLine is documentosTransporte.wsdl Line.
type TransportLine struct {
	OrderReferences    []TransportOrderReference `xml:"OrderReferences,omitempty" json:"orderReferences,omitempty"`
	ProductDescription string                    `xml:"ProductDescription" json:"productDescription"`
	Quantity           string                    `xml:"Quantity" json:"quantity"`
	UnitOfMeasure      string                    `xml:"UnitOfMeasure" json:"unitOfMeasure"`
	UnitPrice          string                    `xml:"UnitPrice" json:"unitPrice"`
}

func (l TransportLine) check(ps *Problems, prefix string) {
	for i, o := range l.OrderReferences {
		if o.OriginatingON != "" && utf8.RuneCountInString(o.OriginatingON) > 60 {
			ps.add(fmt.Sprintf("%s.OrderReferences[%d].OriginatingON", prefix, i), "must be 1..60 characters")
		}
	}
	if l.ProductDescription == "" || utf8.RuneCountInString(l.ProductDescription) > 200 {
		ps.add(prefix+".ProductDescription", "must be 1..200 characters")
	}
	if !ValidDecimal(l.Quantity) {
		ps.add(prefix+".Quantity", "must be a non-negative decimal")
	}
	if l.UnitOfMeasure == "" || utf8.RuneCountInString(l.UnitOfMeasure) > 20 {
		ps.add(prefix+".UnitOfMeasure", "must be 1..20 characters")
	}
	if !ValidDecimal(l.UnitPrice) {
		ps.add(prefix+".UnitPrice", "must be a non-negative monetary decimal")
	}
}

// SendTransportDocRequest is the input to AT DocumentosTransporte envioDocumentoTransporte.
type SendTransportDocRequest struct {
	TaxRegistrationNumber string          `json:"taxRegistrationNumber"`
	CompanyName           string          `json:"companyName"`
	CompanyAddress        AddressPT       `json:"companyAddress"`
	DocumentNumber        string          `json:"documentNumber"`
	ATCUD                 string          `json:"atcud"`
	ATDocCodeID           string          `json:"atDocCodeID,omitempty"`
	MovementStatus        string          `json:"movementStatus"`
	MovementDate          string          `json:"movementDate"`
	MovementType          string          `json:"movementType"`
	CustomerTaxID         string          `json:"customerTaxID,omitempty"`
	SupplierTaxID         string          `json:"supplierTaxID,omitempty"`
	CustomerAddress       *AddressPT      `json:"customerAddress,omitempty"`
	CustomerName          string          `json:"customerName,omitempty"`
	AddressTo             *AddressPT      `json:"addressTo,omitempty"`
	AddressFrom           AddressPT       `json:"addressFrom"`
	MovementEndTime       string          `json:"movementEndTime,omitempty"`
	MovementStartTime     string          `json:"movementStartTime"`
	VehicleID             string          `json:"vehicleID,omitempty"`
	Lines                 []TransportLine `json:"lines"`
}

// Check validates req against documentosTransporte.wsdl and Portaria n.º 195/2020.
func (req SendTransportDocRequest) Check() error {
	var ps Problems
	if !ValidNIF(req.TaxRegistrationNumber) {
		ps.add("TaxRegistrationNumber", "must be a valid 9-digit Portuguese NIF")
	}
	if req.CompanyName == "" || utf8.RuneCountInString(req.CompanyName) > 100 {
		ps.add("CompanyName", "must be 1..100 characters")
	}
	req.CompanyAddress.check(&ps, "CompanyAddress")
	if !ValidDocumentNo(req.DocumentNumber) {
		ps.add("DocumentNumber", "must match '<Type> <Series>/<Number>' (1..60 chars)")
	}
	if !ValidATCUD(req.ATCUD) {
		ps.add("ATCUD", "must match '<ValidationCode>-<Seq>' (or '0-<Seq>')")
	}
	if req.ATDocCodeID != "" && utf8.RuneCountInString(req.ATDocCodeID) > 200 {
		ps.add("ATDocCodeID", "must be at most 200 characters")
	}
	if _, ok := Find(MovementStatuses, req.MovementStatus); !ok {
		ps.add("MovementStatus", "must be one of N, T, A")
	}
	if !ValidDate(req.MovementDate) {
		ps.add("MovementDate", "must be a valid YYYY-MM-DD date")
	}
	if _, ok := Find(MovementTypes, req.MovementType); !ok {
		ps.add("MovementType", "must be one of GR, GT, GA, GC, GD")
	}
	if req.CustomerTaxID != "" && req.SupplierTaxID != "" {
		ps.add("CustomerTaxID", "set either CustomerTaxID or SupplierTaxID, not both")
	}
	if req.CustomerTaxID != "" && utf8.RuneCountInString(req.CustomerTaxID) > 20 {
		ps.add("CustomerTaxID", "must be 1..20 characters")
	}
	if req.SupplierTaxID != "" && utf8.RuneCountInString(req.SupplierTaxID) > 20 {
		ps.add("SupplierTaxID", "must be 1..20 characters")
	}
	if req.CustomerAddress != nil {
		req.CustomerAddress.check(&ps, "CustomerAddress")
	}
	if req.CustomerName != "" && utf8.RuneCountInString(req.CustomerName) > 100 {
		ps.add("CustomerName", "must be at most 100 characters")
	}
	if req.AddressTo != nil {
		req.AddressTo.check(&ps, "AddressTo")
	}
	req.AddressFrom.check(&ps, "AddressFrom")
	if req.MovementEndTime != "" && !ValidDateTime(req.MovementEndTime) {
		ps.add("MovementEndTime", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
	if !ValidDateTime(req.MovementStartTime) {
		ps.add("MovementStartTime", "must be a valid xsd:dateTime (YYYY-MM-DDTHH:MM:SS)")
	}
	if req.VehicleID != "" && utf8.RuneCountInString(req.VehicleID) > 32 {
		ps.add("VehicleID", "must be at most 32 characters")
	}
	if len(req.Lines) == 0 {
		ps.add("Lines", "at least one Line is required")
	}
	for i, l := range req.Lines {
		l.check(&ps, fmt.Sprintf("Lines[%d]", i))
	}
	return ps.err()
}

type xmlSendTransportDoc struct {
	XMLName               xml.Name        `xml:"ns0:envioDocumentoTransporteRequestElem"`
	Xmlns                 string          `xml:"xmlns:ns0,attr"`
	TaxRegistrationNumber string          `xml:"TaxRegistrationNumber"`
	CompanyName           string          `xml:"CompanyName"`
	CompanyAddress        AddressPT       `xml:"CompanyAddress"`
	DocumentNumber        string          `xml:"DocumentNumber"`
	ATCUD                 string          `xml:"ATCUD"`
	ATDocCodeID           string          `xml:"ATDocCodeID,omitempty"`
	MovementStatus        string          `xml:"MovementStatus"`
	MovementDate          string          `xml:"MovementDate"`
	MovementType          string          `xml:"MovementType"`
	CustomerTaxID         string          `xml:"CustomerTaxID,omitempty"`
	SupplierTaxID         string          `xml:"SupplierTaxID,omitempty"`
	CustomerAddress       *AddressPT      `xml:"CustomerAddress,omitempty"`
	CustomerName          string          `xml:"CustomerName,omitempty"`
	AddressTo             *AddressPT      `xml:"AddressTo,omitempty"`
	AddressFrom           AddressPT       `xml:"AddressFrom"`
	MovementEndTime       string          `xml:"MovementEndTime,omitempty"`
	MovementStartTime     string          `xml:"MovementStartTime"`
	VehicleID             string          `xml:"VehicleID,omitempty"`
	Lines                 []TransportLine `xml:"Line"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req SendTransportDocRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlSendTransportDoc{
		Xmlns:                 TransportNS,
		TaxRegistrationNumber: req.TaxRegistrationNumber,
		CompanyName:           req.CompanyName,
		CompanyAddress:        req.CompanyAddress,
		DocumentNumber:        req.DocumentNumber,
		ATCUD:                 req.ATCUD,
		ATDocCodeID:           req.ATDocCodeID,
		MovementStatus:        req.MovementStatus,
		MovementDate:          req.MovementDate,
		MovementType:          req.MovementType,
		CustomerTaxID:         req.CustomerTaxID,
		SupplierTaxID:         req.SupplierTaxID,
		CustomerAddress:       req.CustomerAddress,
		CustomerName:          req.CustomerName,
		AddressTo:             req.AddressTo,
		AddressFrom:           req.AddressFrom,
		MovementEndTime:       req.MovementEndTime,
		MovementStartTime:     req.MovementStartTime,
		VehicleID:             req.VehicleID,
		Lines:                 req.Lines,
	})
}

// TransportResponseStatus is one status entry in AT's StockMovementResponse.
type TransportResponseStatus struct {
	ReturnCode    int    `xml:"ReturnCode" json:"returnCode"`
	ReturnMessage string `xml:"ReturnMessage,omitempty" json:"returnMessage,omitempty"`
}

// TransportResponse is AT's envioDocumentoTransporteResponseElem.
type TransportResponse struct {
	ResponseStatus []TransportResponseStatus `xml:"ResponseStatus" json:"responseStatus"`
	DocumentNumber string                    `xml:"DocumentNumber,omitempty" json:"documentNumber,omitempty"`
	ATCUD          string                    `xml:"ATCUD,omitempty" json:"atcud,omitempty"`
	ATDocCodeID    string                    `xml:"ATDocCodeID,omitempty" json:"atDocCodeID,omitempty"`
}

// OK reports whether AT returned at least one status and every ReturnCode is 0.
func (r TransportResponse) OK() bool {
	if len(r.ResponseStatus) == 0 {
		return false
	}
	for _, s := range r.ResponseStatus {
		if s.ReturnCode != 0 {
			return false
		}
	}
	return true
}

// SendTransportDoc submits a transport document (GR, GT, GA, GC, GD) to AT DocumentosTransporte
// to obtain an ATDocCodeID.
func (c *Client) SendTransportDoc(ctx context.Context, req SendTransportDocRequest) (TransportResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return TransportResponse{}, err
	}
	var out TransportResponse
	if err := c.call(ctx, c.transportURL, TransportSOAPAction, body, &out); err != nil {
		return TransportResponse{}, err
	}
	if out.ResponseStatus == nil {
		out.ResponseStatus = []TransportResponseStatus{}
	}
	return out, nil
}
