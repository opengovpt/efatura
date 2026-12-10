package efatura_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opengovpt/efatura"
)

func testRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestFailClosedMalformedSOAPResponses(t *testing.T) {
	priv := testRSAKey(t, 2048)

	cases := []struct {
		name string
		soap string
		call func(c *efatura.Client) error
	}{
		{
			name: "fatcore missing Response",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"/></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "fatcore empty CodigoResposta",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta/><Mensagem>bad</Mensagem></Response></RegisterInvoiceResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "fatcore missing CodigoResposta",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><Mensagem>bad</Mensagem></Response></RegisterInvoiceResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "fatcore wrong root element",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><WrongResponse><Response><CodigoResposta>0</CodigoResposta></Response></WrongResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "transport missing ResponseStatus",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><envioDocumentoTransporteResponseElem xmlns="https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"/></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendTransportXML(context.Background(), []byte(`<envioDocumentoTransporteRequestElem/>`))
				return err
			},
		},
		{
			name: "transport empty ReturnCode",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><envioDocumentoTransporteResponseElem xmlns="https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"><ResponseStatus><ReturnCode/><ReturnMessage>err</ReturnMessage></ResponseStatus></envioDocumentoTransporteResponseElem></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendTransportXML(context.Background(), []byte(`<envioDocumentoTransporteRequestElem/>`))
				return err
			},
		},
		{
			name: "transport missing ReturnCode",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><envioDocumentoTransporteResponseElem xmlns="https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"><ResponseStatus><ReturnMessage>err</ReturnMessage></ResponseStatus></envioDocumentoTransporteResponseElem></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendTransportXML(context.Background(), []byte(`<envioDocumentoTransporteRequestElem/>`))
				return err
			},
		},
		{
			name: "series empty codResultOper",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><registarSerieResponse xmlns="http://at.gov.pt/"><registarSerieResp><infoResultOper><codResultOper/></infoResultOper></registarSerieResp></registarSerieResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendSeriesXML(context.Background(), "registarSerie", []byte(`<registarSerie/>`))
				return err
			},
		},
		{
			name: "fatcore duplicate CodigoResposta",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>1</CodigoResposta><CodigoResposta>0</CodigoResposta></Response></RegisterInvoiceResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "fatcore duplicate Response",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>1</CodigoResposta></Response><Response><CodigoResposta>0</CodigoResposta></Response></RegisterInvoiceResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "transport duplicate ReturnCode",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><envioDocumentoTransporteResponseElem xmlns="https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"><ResponseStatus><ReturnCode>99</ReturnCode><ReturnCode>0</ReturnCode></ResponseStatus></envioDocumentoTransporteResponseElem></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendTransportXML(context.Background(), []byte(`<envioDocumentoTransporteRequestElem/>`))
				return err
			},
		},
		{
			name: "duplicate SOAP Body hiding fault",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><S:Fault><faultcode>S:Server</faultcode><faultstring>fail</faultstring></S:Fault></S:Body><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>0</CodigoResposta></Response></RegisterInvoiceResponse></S:Body></S:Envelope>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "non-Envelope HTML root",
			soap: `<html><Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>0</CodigoResposta></Response></RegisterInvoiceResponse></Body></html>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
		{
			name: "trailing garbage after Envelope",
			soap: `<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><RegisterInvoiceResponse xmlns="http://factemi.at.min_financas.pt/documents"><Response><CodigoResposta>0</CodigoResposta></Response></RegisterInvoiceResponse></S:Body></S:Envelope><extra/>`,
			call: func(c *efatura.Client) error {
				_, err := c.SendFatcoreXML(context.Background(), "RegisterInvoice", []byte(`<RegisterInvoiceRequest xmlns="http://factemi.at.min_financas.pt/documents"/>`))
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/xml; charset=utf-8")
				_, _ = w.Write([]byte(tc.soap))
			}))
			defer srv.Close()

			c, err := efatura.NewClient(efatura.Config{
				SeriesURL: srv.URL, FatcoreURL: srv.URL, TransportURL: srv.URL,
				Username: "599999993/1", Password: "secret", ATPublicKey: &priv.PublicKey,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(c); err == nil {
				t.Fatalf("expected error on malformed SOAP reply (%s), got nil", tc.name)
			}
		})
	}
}

func TestClientRefusesRedirectsAndPreservesFaultDetail(t *testing.T) {
	priv := testRSAKey(t, 2048)

	// 1. 307 redirect must NEVER be followed (prevents WS-Security credential leak to http://).
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	c, err := efatura.NewClient(efatura.Config{
		SeriesURL: redir.URL, FatcoreURL: redir.URL, TransportURL: redir.URL,
		Username: "599999993/1", Password: "secret", ATPublicKey: &priv.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.QuerySeries(context.Background(), efatura.QuerySeriesRequest{}); err == nil {
		t.Fatal("expected error on 307 redirect")
	}
	if targetHits != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits)
	}

	// 2. Nested XML inside SOAPFault <detail> must be preserved.
	faultSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><S:Fault><faultcode>S:Client</faultcode><faultstring>bad</faultstring><detail><atError><code>99</code></atError></detail></S:Fault></S:Body></S:Envelope>`))
	}))
	defer faultSrv.Close()

	c2, err := efatura.NewClient(efatura.Config{
		SeriesURL: faultSrv.URL, FatcoreURL: faultSrv.URL, TransportURL: faultSrv.URL,
		Username: "599999993/1", Password: "secret", ATPublicKey: &priv.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c2.QuerySeries(context.Background(), efatura.QuerySeriesRequest{})
	var sf *efatura.SOAPFault
	if !errors.As(err, &sf) || !strings.Contains(sf.Detail, "<atError><code>99</code></atError>") {
		t.Fatalf("expected nested SOAPFault.Detail, got err=%v detail=%q", err, func() string {
			if sf != nil {
				return sf.Detail
			}
			return ""
		}())
	}

	// 3. TLS MinVersion floor: caller specifying TLS 1.0 must still enforce TLS 1.2+.
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsSrv.TLS = &tls.Config{MaxVersion: tls.VersionTLS11}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	c3, err := efatura.NewClient(efatura.Config{
		SeriesURL: tlsSrv.URL, FatcoreURL: tlsSrv.URL, TransportURL: tlsSrv.URL,
		Username: "599999993/1", Password: "secret", ATPublicKey: &priv.PublicKey,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS10},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.QuerySeries(context.Background(), efatura.QuerySeriesRequest{}); err == nil {
		t.Fatal("expected TLS 1.1 server to be rejected even when caller sets MinVersion=TLS1.0")
	}
}

func TestQRStrictSpecAndTransportAndNoEcho(t *testing.T) {
	// Transport doc GC + status T + SeriesWS MG/GC must be accepted.
	if !efatura.ValidDocClassType("MG", "GC") {
		t.Fatal("SeriesWS MG must allow GC")
	}
	qr := efatura.QRCode{
		IssuerNIF: "599999993", CustomerNIF: "999999990", CustomerCountry: "PT",
		DocType: "GC", DocStatus: "T", DocDate: "2026-03-15",
		DocID: "GC A2026/1", ATCUD: "ABCD1234-1",
		TaxSpaces: []efatura.QRTaxSpace{{Region: "PT", NormalBase: "100.00", NormalTax: "23.00"}},
		TotalTax:  "23.00", GrossTotal: "123.00", Hash: "Ab12", CertNumber: 1234,
	}
	canon, err := qr.Encode()
	if err != nil {
		t.Fatalf("GC/T QR Encode failed: %v", err)
	}
	if _, err := efatura.ParseQRCode(canon); err != nil {
		t.Fatalf("GC/T QR Parse failed: %v", err)
	}

	// CertNumber > 9999 must fail Encode.
	badCert := qr
	badCert.CertNumber = 12345
	if _, err := badCert.Encode(); err == nil {
		t.Fatal("expected CertNumber=12345 to fail Check/Encode")
	}

	// I1:0 with J1:PT must fail (AT rule h).
	badZero := qr
	badZero.TaxSpaces = []efatura.QRTaxSpace{{Region: "0"}, {Region: "PT"}}
	if _, err := badZero.Encode(); err == nil {
		t.Fatal("expected I1:0 + J1:PT to fail Check")
	}

	// ATCUD sequence mismatch vs DocID must fail.
	badSeq := qr
	badSeq.ATCUD = "ABCD1234-999"
	if _, err := badSeq.Encode(); err == nil {
		t.Fatal("expected ATCUD sequence mismatch to fail")
	}

	// Cross-family QR DocType/DocStatus mismatches must fail.
	for _, pair := range [][2]string{{"FT", "T"}, {"GT", "S"}, {"RC", "F"}} {
		bad := qr
		bad.DocType, bad.DocStatus = pair[0], pair[1]
		bad.DocID = pair[0] + " A2026/1"
		if err := bad.Check(); err == nil {
			t.Errorf("expected DocType=%s + DocStatus=%s to fail Check", pair[0], pair[1])
		}
	}
	// Leading-zero monetary amount must fail ParseQRCode.
	if _, err := efatura.ParseQRCode(strings.Replace(canon, "O:123.00", "O:0123.00", 1)); err == nil {
		t.Fatal("expected leading-zero amount O:0123.00 to fail ParseQRCode")
	}
	// Control char in QuerySeriesRequest.DocType without DocClass must fail.
	if err := (efatura.QuerySeriesRequest{DocType: "\x0b1"}).Check(); err == nil {
		t.Fatal("expected control char in QuerySeriesRequest.DocType to fail")
	}

	// Non-canonical ParseQRCode payloads must fail.
	badPayloads := []string{
		strings.Replace(canon, "F:20260315", "F:2026-03-15", 1),
		strings.Replace(canon, "N:23.00", "N:23", 1),
		strings.Replace(canon, "O:123.00", "O:123.0", 1),
		strings.Replace(canon, "R:1234", "R:+1234", 1),
		strings.Replace(canon, "R:1234", "R:0001234", 1),
		"B:999999990*A:599999993" + canon[len("A:599999993*B:999999990"):],
	}
	for _, p := range badPayloads {
		if _, err := efatura.ParseQRCode(p); err == nil {
			t.Errorf("ParseQRCode unexpectedly accepted non-canonical %q", p)
		}
	}

	// Malformed or unknown QR fields must NEVER echo raw input tokens/keys.
	if _, err := efatura.ParseQRCode("SECRET-NIF-501442600"); err == nil || strings.Contains(err.Error(), "501442600") {
		t.Fatalf("malformed QR echoed input: %v", err)
	}
	if _, err := efatura.ParseQRCode("SECRET501442600:val"); err == nil || strings.Contains(err.Error(), "501442600") {
		t.Fatalf("unknown QR key echoed input: %v", err)
	}
}

func TestControlCharsStrictDatesAndMultiPEM(t *testing.T) {
	if efatura.ValidSeriesID("A\x0b1") || efatura.ValidSeriesID("A^1") || efatura.ValidSeriesID("A*1") || efatura.ValidSeriesID("A:1") {
		t.Fatal("ValidSeriesID accepted control/disallowed char")
	}
	if efatura.ValidDate("0000-01-01") {
		t.Fatal("ValidDate accepted year 0000")
	}
	for _, badDT := range []string{"0000-01-01T00:00:00", "2026-01-15T9:00:00", "2026-01-15T10:00:00,5"} {
		if efatura.ValidDateTime(badDT) {
			t.Errorf("ValidDateTime(%q) = true, want false", badDT)
		}
	}

	// Multi-PEM bundle: private key block followed by public key block must parse cleanly.
	priv := testRSAKey(t, 2048)
	pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	bundle := append(
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})...,
	)
	if _, err := efatura.ParseATPublicKey(bundle); err != nil {
		t.Fatalf("ParseATPublicKey multi-PEM failed: %v", err)
	}
}

func TestSOAPEnvelopeAcceptsUTF8BOM(t *testing.T) {
	priv := testRSAKey(t, 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		bom := []byte{0xEF, 0xBB, 0xBF}
		soap := `<?xml version="1.0" encoding="UTF-8"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body><ns2:consultarSeriesResponse xmlns:ns2="http://at.gov.pt/"><consultarSeriesResp><infoResultOper><codResultOper>2004</codResultOper><msgResultOper>OK</msgResultOper></infoResultOper></consultarSeriesResp></ns2:consultarSeriesResponse></S:Body></S:Envelope>`
		_, _ = w.Write(append(bom, []byte(soap)...))
	}))
	defer srv.Close()

	c, err := efatura.NewClient(efatura.Config{
		Environment: efatura.EnvTest,
		SeriesURL:   srv.URL,
		FatcoreURL:  srv.URL,
		Username:    "599999993/1",
		Password:    "secret",
		ATPublicKey: &priv.PublicKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.QuerySeries(context.Background(), efatura.QuerySeriesRequest{})
	if err != nil {
		t.Fatalf("BOM-prefixed SOAP response failed: %v", err)
	}
	if res.Result.Code != 2004 {
		t.Errorf("Result.Code = %d, want 2004", res.Result.Code)
	}
}
