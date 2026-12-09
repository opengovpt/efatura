// Package fake serves a local pretend AT SOAP server (SeriesWS + fatcorews) that verifies
// real AT WS-Security RSA-PKCS1v15 + AES-128-ECB-PKCS7 UsernameTokens and keeps series state
// in memory, so efaturad can be exercised end-to-end without AT credentials.
package fake

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/opengovpt/efatura"
)

// Server is an http.Handler simulating AT's SeriesWS and fatcorews endpoints.
type Server struct {
	User      string
	Password  string
	PrivKey   *rsa.PrivateKey
	CertPEM   []byte
	Now       func() time.Time // optional clock override for WS-Security Created freshness check
	mu        sync.Mutex
	series    []efatura.SeriesInfo
	seqCode   int
	Documents int
}

// New creates a fake AT server with a fresh 2048-bit RSA keypair and self-signed certificate.
func New(user, password string) (*Server, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Fake AT Public Key"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return &Server{
		User:     user,
		Password: password,
		PrivKey:  priv,
		CertPEM:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

type incomingEnvelope struct {
	Header struct {
		Security struct {
			Token struct {
				Username string `xml:"Username"`
				Password string `xml:"Password"`
				Nonce    string `xml:"Nonce"`
				Created  string `xml:"Created"`
			} `xml:"UsernameToken"`
		} `xml:"Security"`
	} `xml:"Header"`
	Body struct {
		Raw []byte `xml:",innerxml"`
	} `xml:"Body"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeFault(w, "S:Client", "unreadable request body")
		return
	}
	var env incomingEnvelope
	if err := xml.Unmarshal(raw, &env); err != nil {
		writeFault(w, "S:Client", "malformed SOAP envelope")
		return
	}
	tok := efatura.UsernameToken(env.Header.Security.Token)
	user, pass, created, err := efatura.DecryptUsernameToken(tok, s.PrivKey)
	if err != nil || user != s.User || pass != s.Password {
		writeFault(w, "S:Client", "WS-Security authentication failed")
		return
	}
	createdAt, err := time.Parse("2006-01-02T15:04:05.000Z", created)
	if err != nil {
		writeFault(w, "S:Client", "WS-Security invalid Created timestamp")
		return
	}
	nowFn := s.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	skew := nowFn().UTC().Sub(createdAt)
	if skew < -15*time.Minute || skew > 15*time.Minute {
		writeFault(w, "S:Client", "WS-Security Created timestamp outside allowed clock skew")
		return
	}

	dec := xml.NewDecoder(bytes.NewReader(env.Body.Raw))
	var opName string
	for {
		t, err := dec.Token()
		if err != nil {
			writeFault(w, "S:Client", "empty SOAP Body")
			return
		}
		if se, ok := t.(xml.StartElement); ok {
			opName = se.Name.Local
			break
		}
	}

	switch opName {
	case "registarSerie":
		s.handleRegisterSeries(w, env.Body.Raw)
	case "finalizarSerie":
		s.handleFinalizeSeries(w, env.Body.Raw)
	case "anularSerie":
		s.handleCancelSeries(w, env.Body.Raw)
	case "consultarSeries":
		s.handleQuerySeries(w, env.Body.Raw)
	case "envioDocumentoTransporteRequestElem":
		s.handleTransportDoc(w, env.Body.Raw)
	case "RegisterInvoiceRequest", "ChangeInvoiceStatusRequest", "DeleteInvoiceRequest",
		"RegisterWorkRequest", "ChangeWorkStatusRequest", "DeleteWorkRequest",
		"RegisterPaymentRequest", "ChangePaymentStatusRequest", "DeletePaymentRequest":
		s.mu.Lock()
		s.Documents++
		s.mu.Unlock()
		respElem := strings.TrimSuffix(opName, "Request") + "Response"
		now := time.Now().UTC().Format("2006-01-02T15:04:05")
		writeSOAP(w, fmt.Sprintf(
			`<%s xmlns="%s"><Response><CodigoResposta>0</CodigoResposta><Mensagem>Registo efetuado com sucesso</Mensagem><DataOperacao>%s</DataOperacao></Response></%s>`,
			respElem, efatura.FatcoreNS, now, respElem))
	default:
		writeFault(w, "S:Client", "unknown SOAP operation "+opName)
	}
}

func (s *Server) handleRegisterSeries(w http.ResponseWriter, body []byte) {
	var in struct {
		Series             string `xml:"serie"`
		SeriesType         string `xml:"tipoSerie"`
		DocClass           string `xml:"classeDoc"`
		DocType            string `xml:"tipoDoc"`
		InitialSeq         string `xml:"numInicialSeq"`
		ExpectedStartDate  string `xml:"dataInicioPrevUtiliz"`
		SoftwareCertNumber int    `xml:"numCertSWFatur"`
		ProcessingMethod   string `xml:"meioProcessamento"`
	}
	if err := xml.Unmarshal(body, &in); err != nil {
		writeFault(w, "S:Client", "invalid registarSerie body")
		return
	}
	nif, _, _ := strings.Cut(s.User, "/")
	if !efatura.ValidNIF(nif) {
		nif = "599999993"
	}
	now := time.Now().UTC()
	s.mu.Lock()
	s.seqCode++
	code := fmt.Sprintf("FAKE%04d", s.seqCode)
	info := efatura.SeriesInfo{
		Series:             in.Series,
		SeriesType:         in.SeriesType,
		DocClass:           in.DocClass,
		DocType:            in.DocType,
		InitialSeq:         in.InitialSeq,
		ExpectedStartDate:  in.ExpectedStartDate,
		ProcessingMethod:   in.ProcessingMethod,
		SoftwareCertNumber: in.SoftwareCertNumber,
		ValidationCode:     code,
		RegisteredDate:     now.Format("2006-01-02"),
		State:              "A",
		StateDate:          now.Format("2006-01-02T15:04:05"),
		CommunicatedByNIF:  nif,
	}
	s.series = append(s.series, info)
	s.mu.Unlock()

	type resp struct {
		XMLName xml.Name               `xml:"ns2:registarSerieResponse"`
		Xmlns   string                 `xml:"xmlns:ns2,attr"`
		Body    efatura.SeriesResponse `xml:"registarSerieResp"`
	}
	b, _ := xml.Marshal(resp{
		Xmlns: efatura.SeriesNS,
		Body: efatura.SeriesResponse{
			Series: &info,
			Result: efatura.OperationResult{Code: 2001, Message: "Série registada com sucesso"},
		},
	})
	writeSOAP(w, string(b))
}

func (s *Server) handleFinalizeSeries(w http.ResponseWriter, body []byte) {
	var in struct {
		Series         string `xml:"serie"`
		ValidationCode string `xml:"codValidacaoSerie"`
		LastDocSeq     string `xml:"seqUltimoDocEmitido"`
		Justification  string `xml:"justificacao"`
	}
	if err := xml.Unmarshal(body, &in); err != nil {
		writeFault(w, "S:Client", "invalid finalizarSerie body")
		return
	}
	var updated *efatura.SeriesInfo
	s.mu.Lock()
	for i := range s.series {
		if s.series[i].Series == in.Series && s.series[i].ValidationCode == in.ValidationCode {
			s.series[i].State = "F"
			s.series[i].LastDocSeq = in.LastDocSeq
			s.series[i].Justification = in.Justification
			s.series[i].StateDate = time.Now().UTC().Format("2006-01-02T15:04:05")
			cp := s.series[i]
			updated = &cp
			break
		}
	}
	s.mu.Unlock()
	res := efatura.OperationResult{Code: 2002, Message: "Série finalizada com sucesso"}
	if updated == nil {
		res = efatura.OperationResult{Code: 4004, Message: "Série não encontrada"}
	}
	type resp struct {
		XMLName xml.Name               `xml:"ns2:finalizarSerieResponse"`
		Xmlns   string                 `xml:"xmlns:ns2,attr"`
		Body    efatura.SeriesResponse `xml:"finalizarSerieResp"`
	}
	b, _ := xml.Marshal(resp{Xmlns: efatura.SeriesNS, Body: efatura.SeriesResponse{Series: updated, Result: res}})
	writeSOAP(w, string(b))
}

func (s *Server) handleCancelSeries(w http.ResponseWriter, body []byte) {
	var in struct {
		Series         string `xml:"serie"`
		ValidationCode string `xml:"codValidacaoSerie"`
		Reason         string `xml:"motivo"`
	}
	if err := xml.Unmarshal(body, &in); err != nil {
		writeFault(w, "S:Client", "invalid anularSerie body")
		return
	}
	var updated *efatura.SeriesInfo
	s.mu.Lock()
	for i := range s.series {
		if s.series[i].Series == in.Series && s.series[i].ValidationCode == in.ValidationCode {
			s.series[i].State = "N"
			s.series[i].StateReason = in.Reason
			s.series[i].StateDate = time.Now().UTC().Format("2006-01-02T15:04:05")
			cp := s.series[i]
			updated = &cp
			break
		}
	}
	s.mu.Unlock()
	res := efatura.OperationResult{Code: 2003, Message: "Série anulada com sucesso"}
	if updated == nil {
		res = efatura.OperationResult{Code: 4004, Message: "Série não encontrada"}
	}
	type resp struct {
		XMLName xml.Name               `xml:"ns2:anularSerieResponse"`
		Xmlns   string                 `xml:"xmlns:ns2,attr"`
		Body    efatura.SeriesResponse `xml:"anularSerieResp"`
	}
	b, _ := xml.Marshal(resp{Xmlns: efatura.SeriesNS, Body: efatura.SeriesResponse{Series: updated, Result: res}})
	writeSOAP(w, string(b))
}

func (s *Server) handleQuerySeries(w http.ResponseWriter, body []byte) {
	var in struct {
		Series         string `xml:"serie"`
		DocClass       string `xml:"classeDoc"`
		DocType        string `xml:"tipoDoc"`
		ValidationCode string `xml:"codValidacaoSerie"`
		State          string `xml:"estado"`
	}
	_ = xml.Unmarshal(body, &in)

	s.mu.Lock()
	var matched []efatura.SeriesInfo
	for _, info := range s.series {
		if in.Series != "" && info.Series != in.Series {
			continue
		}
		if in.DocClass != "" && info.DocClass != in.DocClass {
			continue
		}
		if in.DocType != "" && info.DocType != in.DocType {
			continue
		}
		if in.ValidationCode != "" && info.ValidationCode != in.ValidationCode {
			continue
		}
		if in.State != "" && info.State != in.State {
			continue
		}
		matched = append(matched, info)
	}
	s.mu.Unlock()

	type resp struct {
		XMLName xml.Name                    `xml:"ns2:consultarSeriesResponse"`
		Xmlns   string                      `xml:"xmlns:ns2,attr"`
		Body    efatura.QuerySeriesResponse `xml:"consultarSeriesResp"`
	}
	b, _ := xml.Marshal(resp{
		Xmlns: efatura.SeriesNS,
		Body: efatura.QuerySeriesResponse{
			Series: matched,
			Result: efatura.OperationResult{Code: 2004, Message: "Consulta efetuada com sucesso"},
		},
	})
	writeSOAP(w, string(b))
}

func (s *Server) handleTransportDoc(w http.ResponseWriter, body []byte) {
	var in struct {
		DocumentNumber string `xml:"DocumentNumber"`
		ATCUD          string `xml:"ATCUD"`
	}
	if err := xml.Unmarshal(body, &in); err != nil {
		writeFault(w, "S:Client", "invalid envioDocumentoTransporte body")
		return
	}
	s.mu.Lock()
	s.Documents++
	code := fmt.Sprintf("ATFAKE%06d", s.Documents)
	s.mu.Unlock()

	type resp struct {
		XMLName        xml.Name                          `xml:"ns2:envioDocumentoTransporteResponseElem"`
		Xmlns          string                            `xml:"xmlns:ns2,attr"`
		ResponseStatus []efatura.TransportResponseStatus `xml:"ResponseStatus"`
		DocumentNumber string                            `xml:"DocumentNumber"`
		ATCUD          string                            `xml:"ATCUD"`
		ATDocCodeID    string                            `xml:"ATDocCodeID"`
	}
	b, _ := xml.Marshal(resp{
		Xmlns:          efatura.TransportNS,
		ResponseStatus: []efatura.TransportResponseStatus{{ReturnCode: 0, ReturnMessage: "Documento de transporte comunicado com sucesso"}},
		DocumentNumber: in.DocumentNumber,
		ATCUD:          in.ATCUD,
		ATDocCodeID:    code,
	})
	writeSOAP(w, string(b))
}

func writeSOAP(w http.ResponseWriter, inner string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body>`+inner+`</S:Body></S:Envelope>`)
}

func writeFault(w http.ResponseWriter, code, msg string) {
	type soapFaultBody struct {
		XMLName xml.Name `xml:"S:Fault"`
		Code    string   `xml:"faultcode"`
		String  string   `xml:"faultstring"`
	}
	b, _ := xml.Marshal(soapFaultBody{Code: code, String: msg})
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body>`+string(b)+`</S:Body></S:Envelope>`)
}
