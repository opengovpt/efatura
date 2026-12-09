package efatura_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opengovpt/efatura"
)

func setupMTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test AT CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(cn string, eku x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
	}

	srvCertPEM, srvKeyPEM := signLeaf("127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	srvTLS, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	cliCertPEM, cliKeyPEM := signLeaf("599999993", x509.ExtKeyUsageClientAuth, nil)
	cliCert, err := efatura.LoadClientCertificate(cliCertPEM, cliKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvTLS},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	return ts, efatura.ClientTLSConfig(cliCert, caPool)
}

func verifyWSSEHeader(t *testing.T, raw []byte, atPriv *rsa.PrivateKey, wantUser, wantPass string) string {
	t.Helper()
	type env struct {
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
	var e env
	if err := xml.Unmarshal(raw, &e); err != nil {
		t.Fatalf("unmarshal incoming SOAP envelope: %v", err)
	}
	tok := efatura.UsernameToken{
		Username: e.Header.Security.Token.Username,
		Password: e.Header.Security.Token.Password,
		Nonce:    e.Header.Security.Token.Nonce,
		Created:  e.Header.Security.Token.Created,
	}
	u, p, created, err := efatura.DecryptUsernameToken(tok, atPriv)
	if err != nil {
		t.Fatalf("server DecryptUsernameToken: %v", err)
	}
	if u != wantUser || p != wantPass {
		t.Fatalf("WS-Security credentials got (%q, %q), want (%q, %q)", u, p, wantUser, wantPass)
	}
	if !strings.HasSuffix(created, "Z") {
		t.Fatalf("unexpected Created timestamp %q", created)
	}
	dec := xml.NewDecoder(bytes.NewReader(e.Body.Raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("find body operation: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local
		}
	}
}

func TestClientEndToEndMTLSAndAll13Operations(t *testing.T) {
	atPriv, _, _ := generateTestATKeyAndCert(t)
	const wantUser, wantPass = "599999993/1", "super-secret-password!"

	seen := map[string]int{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing mTLS client cert", http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		op := verifyWSSEHeader(t, raw, atPriv, wantUser, wantPass)
		seen[op]++

		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		switch op {
		case "registarSerie":
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:registarSerieResponse xmlns:ns2="http://at.gov.pt/"><registarSerieResp><infoSerie><serie>A2026</serie><tipoSerie>N</tipoSerie><classeDoc>SI</classeDoc><tipoDoc>FT</tipoDoc><numInicialSeq>1</numInicialSeq><dataInicioPrevUtiliz>2026-01-01</dataInicioPrevUtiliz><meioProcessamento>PI</meioProcessamento><numCertSWFatur>1234</numCertSWFatur><codValidacaoSerie>JJJ12345</codValidacaoSerie><dataRegisto>2026-01-01</dataRegisto><estado>A</estado><dataEstado>2026-01-01T10:00:00</dataEstado><nifComunicou>599999993</nifComunicou></infoSerie><infoResultOper><codResultOper>2001</codResultOper><msgResultOper>Série registada com sucesso</msgResultOper></infoResultOper></registarSerieResp></ns2:registarSerieResponse></S:Body></S:Envelope>`)
		case "finalizarSerie":
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:finalizarSerieResponse xmlns:ns2="http://at.gov.pt/"><finalizarSerieResp><infoResultOper><codResultOper>2002</codResultOper><msgResultOper>Série finalizada</msgResultOper></infoResultOper></finalizarSerieResp></ns2:finalizarSerieResponse></S:Body></S:Envelope>`)
		case "anularSerie":
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:anularSerieResponse xmlns:ns2="http://at.gov.pt/"><anularSerieResp><infoResultOper><codResultOper>2003</codResultOper><msgResultOper>Série anulada</msgResultOper></infoResultOper></anularSerieResp></ns2:anularSerieResponse></S:Body></S:Envelope>`)
		case "consultarSeries":
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:consultarSeriesResponse xmlns:ns2="http://at.gov.pt/"><consultarSeriesResp><infoSerie><serie>A2026</serie><tipoSerie>N</tipoSerie><classeDoc>SI</classeDoc><tipoDoc>FT</tipoDoc><numInicialSeq>1</numInicialSeq><dataInicioPrevUtiliz>2026-01-01</dataInicioPrevUtiliz><meioProcessamento>PI</meioProcessamento><numCertSWFatur>1234</numCertSWFatur><codValidacaoSerie>JJJ12345</codValidacaoSerie><dataRegisto>2026-01-01</dataRegisto><estado>A</estado><dataEstado>2026-01-01T10:00:00</dataEstado><nifComunicou>599999993</nifComunicou></infoSerie><infoResultOper><codResultOper>2004</codResultOper><msgResultOper>Consulta efetuada</msgResultOper></infoResultOper></consultarSeriesResp></ns2:consultarSeriesResponse></S:Body></S:Envelope>`)
		case "envioDocumentoTransporteRequestElem":
			if got := r.Header.Get("SOAPAction"); got != `"`+efatura.TransportSOAPAction+`"` {
				t.Errorf("unexpected Transport SOAPAction: %q", got)
			}
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:envioDocumentoTransporteResponseElem xmlns:ns2="https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"><ResponseStatus><ReturnCode>0</ReturnCode><ReturnMessage>Sucesso</ReturnMessage></ResponseStatus><DocumentNumber>GR A2026/1</DocumentNumber><ATCUD>JJJ12345-1</ATCUD><ATDocCodeID>AT987654321</ATDocCodeID></ns2:envioDocumentoTransporteResponseElem></S:Body></S:Envelope>`)
		default:
			respName := strings.TrimSuffix(op, "Request") + "Response"
			io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><`+respName+` xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>0</CodigoResposta><Mensagem>Registo efetuado com sucesso</Mensagem><DataOperacao>2026-03-15T10:30:01</DataOperacao></Response></`+respName+`></S:Body></S:Envelope>`)
		}
	})

	ts, tlsCfg := setupMTLSServer(t, handler)
	client, err := efatura.NewClient(efatura.Config{
		Environment:  efatura.EnvTest,
		SeriesURL:    ts.URL + "/SeriesWSService",
		FatcoreURL:   ts.URL + "/fatcorews/ws/",
		TransportURL: ts.URL + "/sgdtws/documentosTransporte/",
		Username:     wantUser,
		Password:     wantPass,
		ATPublicKey:  &atPriv.PublicKey,
		TLSConfig:    tlsCfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 4 SeriesWS operations
	regResp, err := client.RegisterSeries(ctx, efatura.RegisterSeriesRequest{
		Series: "A2026", SeriesType: "N", DocClass: "SI", DocType: "FT",
		InitialSeq: "1", ExpectedStartDate: "2026-01-01", SoftwareCertNumber: 1234, ProcessingMethod: "PI",
	})
	if err != nil || !regResp.Result.OK() || regResp.Series == nil || regResp.Series.ValidationCode != "JJJ12345" {
		t.Fatalf("RegisterSeries = %+v, %v", regResp, err)
	}
	qResp, err := client.QuerySeries(ctx, efatura.QuerySeriesRequest{Series: "A2026"})
	if err != nil || !qResp.Result.OK() || len(qResp.Series) != 1 {
		t.Fatalf("QuerySeries = %+v, %v", qResp, err)
	}
	if resp, err := client.FinalizeSeries(ctx, efatura.FinalizeSeriesRequest{
		Series: "A2026", DocClass: "SI", DocType: "FT", ValidationCode: "JJJ12345", LastDocSeq: "5",
	}); err != nil || !resp.Result.OK() {
		t.Fatalf("FinalizeSeries = %+v, %v", resp, err)
	}
	if resp, err := client.CancelSeries(ctx, efatura.CancelSeriesRequest{
		Series: "A2026", DocClass: "SI", DocType: "FT", ValidationCode: "JJJ12345", Reason: "ER", ConfirmNotIssued: true,
	}); err != nil || !resp.Result.OK() {
		t.Fatalf("CancelSeries = %+v, %v", resp, err)
	}

	// 9 fatcorews operations
	invH := efatura.InvoiceHeader{
		InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1", InvoiceDate: "2026-03-15",
		InvoiceType: "FT", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
	}
	workH := efatura.WorkHeader{
		DocumentNumber: "OR A2026/1", ATCUD: "JJJ12345-1", WorkDate: "2026-03-15",
		WorkType: "OR", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
	}
	payH := efatura.PaymentHeader{
		PaymentRefNo: "RC A2026/1", ATCUD: "JJJ12345-1", TransactionDate: "2026-03-20",
		PaymentType: "RC", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
	}

	if resp, err := client.RegisterInvoice(ctx, efatura.RegisterInvoiceRequest{
		AuditFileVersion: "1.04_01", TaxRegistrationNumber: "599999993", TaxEntity: "Global", SoftwareCertificateNumber: 1234,
		InvoiceData: efatura.InvoiceData{
			InvoiceHeader: invH, DocumentStatus: efatura.InvoiceStatus{Status: "N", Date: "2026-03-15T10:30:00"},
			HashCharacters: "AbCd", SystemEntryDate: "2026-03-15T10:30:00",
			LineSummary:    []efatura.InvoiceLineSummary{{TaxPointDate: "2026-03-15", DebitCreditIndicator: "C", Amount: "100.00", Tax: efatura.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"}}},
			DocumentTotals: efatura.DocumentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
		},
	}); err != nil || !resp.OK() {
		t.Fatalf("RegisterInvoice = %+v, %v", resp, err)
	}
	if resp, err := client.ChangeInvoiceStatus(ctx, efatura.ChangeInvoiceStatusRequest{
		TaxRegistrationNumber: "599999993", InvoiceHeader: invH, InvoiceStatus: efatura.InvoiceStatus{Status: "A", Date: "2026-03-16T09:00:00"},
	}); err != nil || !resp.OK() {
		t.Fatalf("ChangeInvoiceStatus = %+v, %v", resp, err)
	}
	if resp, err := client.DeleteInvoice(ctx, efatura.DeleteInvoiceRequest{
		TaxRegistrationNumber: "599999993", Documents: []efatura.InvoiceHeader{invH}, Reason: "Anulação de envio duplicado",
	}); err != nil || !resp.OK() {
		t.Fatalf("DeleteInvoice = %+v, %v", resp, err)
	}
	if resp, err := client.RegisterWork(ctx, efatura.RegisterWorkRequest{
		AuditFileVersion: "1.04_01", TaxRegistrationNumber: "599999993", TaxEntity: "Global", SoftwareCertificateNumber: 1234,
		WorkData: efatura.WorkData{
			WorkHeader: workH, DocumentStatus: efatura.WorkStatus{Status: "N", Date: "2026-03-15T10:30:00"},
			HashCharacters: "0", SystemEntryDate: "2026-03-15T10:30:00",
			LineSummary:    []efatura.WorkLineSummary{{TaxPointDate: "2026-03-15", DebitCreditIndicator: "C", Amount: "50.00"}},
			DocumentTotals: efatura.DocumentTotals{TaxPayable: "0.00", NetTotal: "50.00", GrossTotal: "50.00"},
		},
	}); err != nil || !resp.OK() {
		t.Fatalf("RegisterWork = %+v, %v", resp, err)
	}
	if resp, err := client.ChangeWorkStatus(ctx, efatura.ChangeWorkStatusRequest{
		TaxRegistrationNumber: "599999993", WorkHeader: workH, WorkStatus: efatura.WorkStatus{Status: "F", Date: "2026-03-16T09:00:00"},
	}); err != nil || !resp.OK() {
		t.Fatalf("ChangeWorkStatus = %+v, %v", resp, err)
	}
	if resp, err := client.DeleteWork(ctx, efatura.DeleteWorkRequest{
		TaxRegistrationNumber: "599999993", Documents: []efatura.WorkHeader{workH}, Reason: "Remoção de orçamento duplicado",
	}); err != nil || !resp.OK() {
		t.Fatalf("DeleteWork = %+v, %v", resp, err)
	}
	if resp, err := client.RegisterPayment(ctx, efatura.RegisterPaymentRequest{
		AuditFileVersion: "1.04_01", TaxRegistrationNumber: "599999993", TaxEntity: "Global", SoftwareCertificateNumber: 1234,
		PaymentData: efatura.PaymentData{
			PaymentHeader: payH, DocumentStatus: efatura.PaymentStatus{Status: "N", Date: "2026-03-20T10:30:00"},
			SystemEntryDate: "2026-03-20T10:30:00",
			LineSummary:     []efatura.PaymentLineSummary{{SourceDocumentID: []efatura.SourceDocumentID{{OriginatingON: "FT A2026/1", InvoiceDate: "2026-03-15"}}, DebitCreditIndicator: "C", Amount: "100.00"}},
			DocumentTotals:  efatura.DocumentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
		},
	}); err != nil || !resp.OK() {
		t.Fatalf("RegisterPayment = %+v, %v", resp, err)
	}
	if resp, err := client.ChangePaymentStatus(ctx, efatura.ChangePaymentStatusRequest{
		TaxRegistrationNumber: "599999993", PaymentHeader: payH, PaymentStatus: efatura.PaymentStatus{Status: "A", Date: "2026-03-21T09:00:00"},
	}); err != nil || !resp.OK() {
		t.Fatalf("ChangePaymentStatus = %+v, %v", resp, err)
	}
	if resp, err := client.DeletePayment(ctx, efatura.DeletePaymentRequest{
		TaxRegistrationNumber: "599999993", Documents: []efatura.PaymentHeader{payH}, Reason: "Remoção de recibo duplicado",
	}); err != nil || !resp.OK() {
		t.Fatalf("DeletePayment = %+v, %v", resp, err)
	}

	// DocumentosTransporte (1 operation)
	if resp, err := client.SendTransportDoc(ctx, efatura.SendTransportDocRequest{
		TaxRegistrationNumber: "599999993",
		CompanyName:           "Empresa Exemplo, Lda.",
		CompanyAddress:        efatura.AddressPT{AddressDetail: "Rua A 1", City: "Lisboa", PostalCode: "1250-096", Country: "PT"},
		DocumentNumber:        "GR A2026/1",
		ATCUD:                 "JJJ12345-1",
		MovementStatus:        "N",
		MovementDate:          "2026-03-15",
		MovementType:          "GR",
		CustomerTaxID:         "999999990",
		AddressFrom:           efatura.AddressPT{AddressDetail: "Rua A 1", City: "Lisboa", PostalCode: "1250-096", Country: "PT"},
		MovementStartTime:     "2026-03-15T14:00:00",
		Lines:                 []efatura.TransportLine{{ProductDescription: "Caixa", Quantity: "1", UnitOfMeasure: "UN", UnitPrice: "10.00"}},
	}); err != nil || !resp.OK() || resp.ATDocCodeID != "AT987654321" {
		t.Fatalf("SendTransportDoc = %+v, %v", resp, err)
	}

	if len(seen) != 14 {
		t.Fatalf("expected all 14 operations to hit AT server, saw %d: %v", len(seen), seen)
	}
}

func TestClientSOAPFaultAndSecurity(t *testing.T) {
	atPriv, _, _ := generateTestATKeyAndCert(t)

	// Plain HTTP to non-loopback host must be refused.
	if _, err := efatura.NewClient(efatura.Config{
		SeriesURL:   "http://example.com/SeriesWSService",
		Username:    "599999993/1",
		Password:    "secret",
		ATPublicKey: &atPriv.PublicKey,
	}); err == nil {
		t.Fatal("expected plain HTTP non-loopback endpoint to be refused")
	}

	// SOAP Fault decoding on HTTP 500.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><S:Fault><faultcode>S:Client</faultcode><faultstring>Invalid credentials</faultstring></S:Fault></S:Body></S:Envelope>`)
	}))
	defer ts.Close()

	const pw = "top-secret-never-leak"
	c, err := efatura.NewClient(efatura.Config{
		SeriesURL:   ts.URL,
		FatcoreURL:  ts.URL,
		Username:    "599999993/1",
		Password:    pw,
		ATPublicKey: &atPriv.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.QuerySeries(context.Background(), efatura.QuerySeriesRequest{})
	var fault *efatura.SOAPFault
	if !errors.As(err, &fault) {
		t.Fatalf("expected *SOAPFault, got %v", err)
	}
	if fault.Code != "S:Client" || fault.String != "Invalid credentials" || fault.StatusCode != 500 {
		t.Fatalf("unexpected fault: %+v", fault)
	}
	if strings.Contains(err.Error(), pw) {
		t.Fatal("password leaked into error message")
	}
}
