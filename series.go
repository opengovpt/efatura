package efatura

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
)

// SeriesWS (Comunicacao_Series.wsdl, namespace http://at.gov.pt/).
// Because the official schema omits elementFormDefault, child elements of every operation
// are unqualified while the top-level operation element carries the http://at.gov.pt/ namespace.

// RegisterSeriesRequest is the input to SeriesWS registarSerie.
type RegisterSeriesRequest struct {
	Series             string `json:"series"`
	SeriesType         string `json:"seriesType"`
	DocClass           string `json:"docClass"`
	DocType            string `json:"docType"`
	InitialSeq         string `json:"initialSeq"`
	ExpectedStartDate  string `json:"expectedStartDate"`
	SoftwareCertNumber int    `json:"softwareCertNumber"`
	ProcessingMethod   string `json:"processingMethod"`
}

// Check validates req against Comunicacao_Series.wsdl and AT business rules.
func (req RegisterSeriesRequest) Check() error {
	var ps Problems
	if !ValidSeriesID(req.Series) {
		ps.add("Series", "must be 1..35 characters with no whitespace or '/'")
	}
	if _, ok := Find(SeriesTypes, req.SeriesType); !ok {
		ps.add("SeriesType", "must be one of N, F, R")
	}
	if _, ok := Find(DocClasses, req.DocClass); !ok {
		ps.add("DocClass", "must be one of SI, MG, WD, PY")
	} else if !ValidDocClassType(req.DocClass, req.DocType) {
		ps.add("DocType", "not valid for DocClass "+req.DocClass)
	}
	if !validSeqString(req.InitialSeq) {
		ps.add("InitialSeq", "must be a positive integer of 1..25 digits")
	}
	if !ValidDate(req.ExpectedStartDate) {
		ps.add("ExpectedStartDate", "must be a valid YYYY-MM-DD date")
	}
	if !validCertNumber(req.SoftwareCertNumber) {
		ps.add("SoftwareCertNumber", "must be between 0 and 9999")
	}
	if _, ok := Find(ProcessingMethods, req.ProcessingMethod); !ok {
		ps.add("ProcessingMethod", "must be one of PI, PF, OM")
	}
	return ps.err()
}

type xmlRegisterSeries struct {
	XMLName            xml.Name `xml:"ns0:registarSerie"`
	Xmlns              string   `xml:"xmlns:ns0,attr"`
	Series             string   `xml:"serie"`
	SeriesType         string   `xml:"tipoSerie"`
	DocClass           string   `xml:"classeDoc"`
	DocType            string   `xml:"tipoDoc"`
	InitialSeq         string   `xml:"numInicialSeq"`
	ExpectedStartDate  string   `xml:"dataInicioPrevUtiliz"`
	SoftwareCertNumber int      `xml:"numCertSWFatur"`
	ProcessingMethod   string   `xml:"meioProcessamento"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req RegisterSeriesRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlRegisterSeries{
		Xmlns:              SeriesNS,
		Series:             req.Series,
		SeriesType:         req.SeriesType,
		DocClass:           req.DocClass,
		DocType:            req.DocType,
		InitialSeq:         req.InitialSeq,
		ExpectedStartDate:  req.ExpectedStartDate,
		SoftwareCertNumber: req.SoftwareCertNumber,
		ProcessingMethod:   req.ProcessingMethod,
	})
}

// FinalizeSeriesRequest is the input to SeriesWS finalizarSerie.
type FinalizeSeriesRequest struct {
	Series         string `json:"series"`
	DocClass       string `json:"docClass"`
	DocType        string `json:"docType"`
	ValidationCode string `json:"validationCode"`
	LastDocSeq     string `json:"lastDocSeq"`
	Justification  string `json:"justification,omitempty"`
}

// Check validates req against Comunicacao_Series.wsdl.
func (req FinalizeSeriesRequest) Check() error {
	var ps Problems
	if !ValidSeriesID(req.Series) {
		ps.add("Series", "must be 1..35 characters with no whitespace or '/'")
	}
	if _, ok := Find(DocClasses, req.DocClass); !ok {
		ps.add("DocClass", "must be one of SI, MG, WD, PY")
	} else if !ValidDocClassType(req.DocClass, req.DocType) {
		ps.add("DocType", "not valid for DocClass "+req.DocClass)
	}
	if !ValidValidationCode(req.ValidationCode) {
		ps.add("ValidationCode", "must be 8 alphanumeric characters")
	}
	if !validSeqString(req.LastDocSeq) {
		ps.add("LastDocSeq", "must be a positive integer of 1..25 digits")
	}
	if req.Justification != "" && !validText(req.Justification, 1, 4000) {
		ps.add("Justification", "must be 1..4000 printable characters")
	}
	return ps.err()
}

type xmlFinalizeSeries struct {
	XMLName        xml.Name `xml:"ns0:finalizarSerie"`
	Xmlns          string   `xml:"xmlns:ns0,attr"`
	Series         string   `xml:"serie"`
	DocClass       string   `xml:"classeDoc"`
	DocType        string   `xml:"tipoDoc"`
	ValidationCode string   `xml:"codValidacaoSerie"`
	LastDocSeq     string   `xml:"seqUltimoDocEmitido"`
	Justification  string   `xml:"justificacao,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req FinalizeSeriesRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlFinalizeSeries{
		Xmlns:          SeriesNS,
		Series:         req.Series,
		DocClass:       req.DocClass,
		DocType:        req.DocType,
		ValidationCode: req.ValidationCode,
		LastDocSeq:     req.LastDocSeq,
		Justification:  req.Justification,
	})
}

// CancelSeriesRequest is the input to SeriesWS anularSerie.
type CancelSeriesRequest struct {
	Series           string `json:"series"`
	DocClass         string `json:"docClass"`
	DocType          string `json:"docType"`
	ValidationCode   string `json:"validationCode"`
	Reason           string `json:"reason"`
	ConfirmNotIssued bool   `json:"confirmNotIssued"`
}

// Check validates req against Comunicacao_Series.wsdl.
func (req CancelSeriesRequest) Check() error {
	var ps Problems
	if !ValidSeriesID(req.Series) {
		ps.add("Series", "must be 1..35 characters with no whitespace or '/'")
	}
	if _, ok := Find(DocClasses, req.DocClass); !ok {
		ps.add("DocClass", "must be one of SI, MG, WD, PY")
	} else if !ValidDocClassType(req.DocClass, req.DocType) {
		ps.add("DocType", "not valid for DocClass "+req.DocClass)
	}
	if !ValidValidationCode(req.ValidationCode) {
		ps.add("ValidationCode", "must be 8 alphanumeric characters")
	}
	if _, ok := Find(CancelReasons, req.Reason); !ok {
		ps.add("Reason", "must be ER")
	}
	if !req.ConfirmNotIssued {
		ps.add("ConfirmNotIssued", "must be true (confirming no documents were issued in this series)")
	}
	return ps.err()
}

type xmlCancelSeries struct {
	XMLName          xml.Name `xml:"ns0:anularSerie"`
	Xmlns            string   `xml:"xmlns:ns0,attr"`
	Series           string   `xml:"serie"`
	DocClass         string   `xml:"classeDoc"`
	DocType          string   `xml:"tipoDoc"`
	ValidationCode   string   `xml:"codValidacaoSerie"`
	Reason           string   `xml:"motivo"`
	ConfirmNotIssued bool     `xml:"declaracaoNaoEmissao"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req CancelSeriesRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlCancelSeries{
		Xmlns:            SeriesNS,
		Series:           req.Series,
		DocClass:         req.DocClass,
		DocType:          req.DocType,
		ValidationCode:   req.ValidationCode,
		Reason:           req.Reason,
		ConfirmNotIssued: req.ConfirmNotIssued,
	})
}

// QuerySeriesRequest is the input to SeriesWS consultarSeries. All filters are optional.
type QuerySeriesRequest struct {
	Series           string `json:"series,omitempty"`
	SeriesType       string `json:"seriesType,omitempty"`
	DocClass         string `json:"docClass,omitempty"`
	DocType          string `json:"docType,omitempty"`
	ValidationCode   string `json:"validationCode,omitempty"`
	RegisteredFrom   string `json:"registeredFrom,omitempty"`
	RegisteredTo     string `json:"registeredTo,omitempty"`
	State            string `json:"state,omitempty"`
	ProcessingMethod string `json:"processingMethod,omitempty"`
}

// Check validates req against Comunicacao_Series.wsdl.
func (req QuerySeriesRequest) Check() error {
	var ps Problems
	if req.Series != "" && !ValidSeriesID(req.Series) {
		ps.add("Series", "must be 1..35 characters with no whitespace or '/'")
	}
	if req.SeriesType != "" {
		if _, ok := Find(SeriesTypes, req.SeriesType); !ok {
			ps.add("SeriesType", "must be one of N, F, R")
		}
	}
	if req.DocClass != "" {
		if _, ok := Find(DocClasses, req.DocClass); !ok {
			ps.add("DocClass", "must be one of SI, MG, WD, PY")
		} else if req.DocType != "" && !ValidDocClassType(req.DocClass, req.DocType) {
			ps.add("DocType", "not valid for DocClass "+req.DocClass)
		}
	} else if req.DocType != "" && !validText(req.DocType, 2, 2) {
		ps.add("DocType", "must be 2 printable characters")
	}
	if req.ValidationCode != "" && !ValidValidationCode(req.ValidationCode) {
		ps.add("ValidationCode", "must be 8 alphanumeric characters")
	}
	if req.RegisteredFrom != "" && !ValidDate(req.RegisteredFrom) {
		ps.add("RegisteredFrom", "must be a valid YYYY-MM-DD date")
	}
	if req.RegisteredTo != "" && !ValidDate(req.RegisteredTo) {
		ps.add("RegisteredTo", "must be a valid YYYY-MM-DD date")
	}
	if req.RegisteredFrom != "" && req.RegisteredTo != "" && ValidDate(req.RegisteredFrom) && ValidDate(req.RegisteredTo) && req.RegisteredFrom > req.RegisteredTo {
		ps.add("RegisteredTo", "must be on or after RegisteredFrom")
	}
	if req.State != "" {
		if _, ok := Find(SeriesStates, req.State); !ok {
			ps.add("State", "must be one of A, N, F")
		}
	}
	if req.ProcessingMethod != "" {
		if _, ok := Find(ProcessingMethods, req.ProcessingMethod); !ok {
			ps.add("ProcessingMethod", "must be one of PI, PF, OM")
		}
	}
	return ps.err()
}

type xmlQuerySeries struct {
	XMLName          xml.Name `xml:"ns0:consultarSeries"`
	Xmlns            string   `xml:"xmlns:ns0,attr"`
	Series           string   `xml:"serie,omitempty"`
	SeriesType       string   `xml:"tipoSerie,omitempty"`
	DocClass         string   `xml:"classeDoc,omitempty"`
	DocType          string   `xml:"tipoDoc,omitempty"`
	ValidationCode   string   `xml:"codValidacaoSerie,omitempty"`
	RegisteredFrom   string   `xml:"dataRegistoDe,omitempty"`
	RegisteredTo     string   `xml:"dataRegistoAte,omitempty"`
	State            string   `xml:"estado,omitempty"`
	ProcessingMethod string   `xml:"meioProcessamento,omitempty"`
}

// MarshalXMLBody validates req and returns its SOAP Body payload element.
func (req QuerySeriesRequest) MarshalXMLBody() ([]byte, error) {
	if err := req.Check(); err != nil {
		return nil, err
	}
	return xml.Marshal(xmlQuerySeries{
		Xmlns:            SeriesNS,
		Series:           req.Series,
		SeriesType:       req.SeriesType,
		DocClass:         req.DocClass,
		DocType:          req.DocType,
		ValidationCode:   req.ValidationCode,
		RegisteredFrom:   req.RegisteredFrom,
		RegisteredTo:     req.RegisteredTo,
		State:            req.State,
		ProcessingMethod: req.ProcessingMethod,
	})
}

// OperationResult is AT's SeriesWS operationResultInfo.
// AT returns Code 2001/2002/2003/2004 on success (2xxx range).
type OperationResult struct {
	Code    int    `xml:"codResultOper" json:"code"`
	Message string `xml:"msgResultOper" json:"message"`
}

// OK reports whether AT returned a 2xxx success code.
func (r OperationResult) OK() bool {
	return r.Code >= 2000 && r.Code < 3000
}

// SeriesInfo is AT's SeriesWS seriesInfo record describing one communicated series.
type SeriesInfo struct {
	Series             string `xml:"serie" json:"series"`
	SeriesType         string `xml:"tipoSerie" json:"seriesType"`
	DocClass           string `xml:"classeDoc" json:"docClass"`
	DocType            string `xml:"tipoDoc" json:"docType"`
	InitialSeq         string `xml:"numInicialSeq" json:"initialSeq"`
	FinalSeq           string `xml:"numFinalSeq,omitempty" json:"finalSeq,omitempty"`
	ExpectedStartDate  string `xml:"dataInicioPrevUtiliz" json:"expectedStartDate"`
	LastDocSeq         string `xml:"seqUltimoDocEmitido,omitempty" json:"lastDocSeq,omitempty"`
	ProcessingMethod   string `xml:"meioProcessamento" json:"processingMethod"`
	SoftwareCertNumber int    `xml:"numCertSWFatur" json:"softwareCertNumber"`
	ValidationCode     string `xml:"codValidacaoSerie" json:"validationCode"`
	RegisteredDate     string `xml:"dataRegisto" json:"registeredDate"`
	State              string `xml:"estado" json:"state"`
	StateReason        string `xml:"motivoEstado,omitempty" json:"stateReason,omitempty"`
	Justification      string `xml:"justificacao,omitempty" json:"justification,omitempty"`
	StateDate          string `xml:"dataEstado" json:"stateDate"`
	CommunicatedByNIF  string `xml:"nifComunicou" json:"communicatedByNIF"`
}

// SeriesResponse is the response returned by RegisterSeries, FinalizeSeries and CancelSeries.
type SeriesResponse struct {
	Series *SeriesInfo     `xml:"infoSerie" json:"series,omitempty"`
	Result OperationResult `xml:"infoResultOper" json:"result"`
}

// QuerySeriesResponse is the response returned by QuerySeries.
type QuerySeriesResponse struct {
	Series []SeriesInfo    `xml:"infoSerie" json:"series"`
	Result OperationResult `xml:"infoResultOper" json:"result"`
}

type xmlOperationResult struct {
	Codes   []string `xml:"codResultOper"`
	Message string   `xml:"msgResultOper"`
}

type xmlSeriesResponseBody struct {
	Series  *SeriesInfo          `xml:"infoSerie"`
	Results []xmlOperationResult `xml:"infoResultOper"`
}

type xmlQuerySeriesResponseBody struct {
	Series  []SeriesInfo         `xml:"infoSerie"`
	Results []xmlOperationResult `xml:"infoResultOper"`
}

type xmlRegisterSeriesResponse struct {
	Resps []xmlSeriesResponseBody `xml:"registarSerieResp"`
}

type xmlFinalizeSeriesResponse struct {
	Resps []xmlSeriesResponseBody `xml:"finalizarSerieResp"`
}

type xmlCancelSeriesResponse struct {
	Resps []xmlSeriesResponseBody `xml:"anularSerieResp"`
}

type xmlQuerySeriesResponse struct {
	Resps []xmlQuerySeriesResponseBody `xml:"consultarSeriesResp"`
}

func decodeSeriesResponse(bodies []xmlSeriesResponseBody, elem string) (SeriesResponse, error) {
	if len(bodies) == 0 {
		return SeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS missing %s", elem)
	}
	if len(bodies) > 1 {
		return SeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS duplicate %s", elem)
	}
	body := bodies[0]
	if len(body.Results) == 0 {
		return SeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS %s missing infoResultOper", elem)
	}
	if len(body.Results) > 1 {
		return SeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS %s duplicate infoResultOper", elem)
	}
	res := body.Results[0]
	code, err := parseRequiredSingleXMLInt(res.Codes, "codResultOper")
	if err != nil {
		return SeriesResponse{}, err
	}
	if body.Series != nil {
		body.Series.ValidationCode = strings.TrimSpace(body.Series.ValidationCode)
	}
	return SeriesResponse{
		Series: body.Series,
		Result: OperationResult{Code: code, Message: res.Message},
	}, nil
}

// SendSeriesXML sends a pre-marshaled SeriesWS SOAP Body XML (registarSerie, finalizarSerie,
// or anularSerie) directly to AT without re-marshaling.
func (c *Client) SendSeriesXML(ctx context.Context, opName string, body []byte) (SeriesResponse, error) {
	switch opName {
	case "registarSerie":
		var out xmlRegisterSeriesResponse
		if err := c.call(ctx, c.seriesURL, "", "registarSerieResponse", body, &out); err != nil {
			return SeriesResponse{}, err
		}
		return decodeSeriesResponse(out.Resps, "registarSerieResp")
	case "finalizarSerie":
		var out xmlFinalizeSeriesResponse
		if err := c.call(ctx, c.seriesURL, "", "finalizarSerieResponse", body, &out); err != nil {
			return SeriesResponse{}, err
		}
		return decodeSeriesResponse(out.Resps, "finalizarSerieResp")
	case "anularSerie":
		var out xmlCancelSeriesResponse
		if err := c.call(ctx, c.seriesURL, "", "anularSerieResponse", body, &out); err != nil {
			return SeriesResponse{}, err
		}
		return decodeSeriesResponse(out.Resps, "anularSerieResp")
	default:
		return SeriesResponse{}, fmt.Errorf("efatura: unknown SeriesWS operation %q", opName)
	}
}

// RegisterSeries registers a new document series with AT SeriesWS and returns its validation code.
func (c *Client) RegisterSeries(ctx context.Context, req RegisterSeriesRequest) (SeriesResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return SeriesResponse{}, err
	}
	return c.SendSeriesXML(ctx, "registarSerie", body)
}

// FinalizeSeries marks a communicated series as finalized in AT SeriesWS.
func (c *Client) FinalizeSeries(ctx context.Context, req FinalizeSeriesRequest) (SeriesResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return SeriesResponse{}, err
	}
	return c.SendSeriesXML(ctx, "finalizarSerie", body)
}

// CancelSeries cancels a previously communicated series in AT SeriesWS.
func (c *Client) CancelSeries(ctx context.Context, req CancelSeriesRequest) (SeriesResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return SeriesResponse{}, err
	}
	return c.SendSeriesXML(ctx, "anularSerie", body)
}

// QuerySeries queries communicated series from AT SeriesWS.
func (c *Client) QuerySeries(ctx context.Context, req QuerySeriesRequest) (QuerySeriesResponse, error) {
	body, err := req.MarshalXMLBody()
	if err != nil {
		return QuerySeriesResponse{}, err
	}
	var out xmlQuerySeriesResponse
	if err := c.call(ctx, c.seriesURL, "", "consultarSeriesResponse", body, &out); err != nil {
		return QuerySeriesResponse{}, err
	}
	if len(out.Resps) == 0 {
		return QuerySeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS missing consultarSeriesResp")
	}
	if len(out.Resps) > 1 {
		return QuerySeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS duplicate consultarSeriesResp")
	}
	resp := out.Resps[0]
	if len(resp.Results) == 0 {
		return QuerySeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS consultarSeriesResp missing infoResultOper")
	}
	if len(resp.Results) > 1 {
		return QuerySeriesResponse{}, fmt.Errorf("efatura: AT SeriesWS consultarSeriesResp duplicate infoResultOper")
	}
	res := resp.Results[0]
	code, err := parseRequiredSingleXMLInt(res.Codes, "codResultOper")
	if err != nil {
		return QuerySeriesResponse{}, err
	}
	series := resp.Series
	if series == nil {
		series = []SeriesInfo{}
	}
	// Normalize trimmed strings if AT pads responses.
	for i := range series {
		series[i].ValidationCode = strings.TrimSpace(series[i].ValidationCode)
	}
	return QuerySeriesResponse{
		Series: series,
		Result: OperationResult{Code: code, Message: res.Message},
	}, nil
}
