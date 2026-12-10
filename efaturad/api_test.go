package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/efatura"
	"github.com/opengovpt/efatura/efaturad/internal/fake"
)

const (
	testReader   = "reader-token-0123456789abcdef"
	testApprover = "approver-token-fedcba9876543210"
)

func setupTestService(t *testing.T) (*httptest.Server, *fake.Server) {
	t.Helper()
	f, err := fake.New("599999993/1", "fake-pass")
	if err != nil {
		t.Fatal(err)
	}
	atSrv := httptest.NewServer(f)
	t.Cleanup(atSrv.Close)

	pub, err := efatura.ParseATPublicKey(f.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	client, err := efatura.NewClient(efatura.Config{
		Environment:  efatura.EnvTest,
		SeriesURL:    atSrv.URL + "/SeriesWSService",
		FatcoreURL:   atSrv.URL + "/fatcorews/ws/",
		TransportURL: atSrv.URL + "/sgdtws/documentosTransporte/",
		Username:     "599999993/1",
		Password:     "fake-pass",
		ATPublicKey:  pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, handler := newService(client, efatura.EnvTest, testReader, testApprover, slog.New(slog.DiscardHandler))
	apiSrv := httptest.NewServer(handler)
	t.Cleanup(apiSrv.Close)
	return apiSrv, f
}

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func TestAuthAndPreviewConfirmFlow(t *testing.T) {
	srv, _ := setupTestService(t)

	// Unauthenticated request gets 401.
	resp, _ := doJSON(t, http.MethodGet, srv.URL+"/v1/lists", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /v1/lists = %d, want 401", resp.StatusCode)
	}

	// Reader can list code tables and validate NIFs.
	resp, raw := doJSON(t, http.MethodGet, srv.URL+"/v1/lists", testReader, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "tax_exemption_codes") {
		t.Fatalf("GET /v1/lists = %d: %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/tools/nif/validate", testReader, map[string]string{"nif": "599999993"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":true`) {
		t.Fatalf("validate NIF = %d: %s", resp.StatusCode, raw)
	}

	// Invalid prepare request returns 422 and NEVER echoes back the invalid sensitive input value.
	const badNIF = "599999994"
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/submissions/invoices/delete", testReader, map[string]any{
		"taxRegistrationNumber": badNIF,
		"dateRange":             map[string]string{"startDate": "2026-03-01", "endDate": "2026-03-31"},
		"reason":                "too short",
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid delete = %d, want 422: %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), badNIF) {
		t.Fatalf("422 response leaked input NIF: %s", raw)
	}

	// Reader prepares a RegisterSeries submission.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/submissions/series/register", testReader, efatura.RegisterSeriesRequest{
		Series:             "A2026",
		SeriesType:         "N",
		DocClass:           "SI",
		DocType:            "FT",
		InitialSeq:         "1",
		ExpectedStartDate:  "2026-01-01",
		SoftwareCertNumber: 1234,
		ProcessingMethod:   "PI",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare-register-series = %d: %s", resp.StatusCode, raw)
	}
	var sub Submission
	if err := json.Unmarshal(raw, &sub); err != nil {
		t.Fatal(err)
	}
	if sub.Status != "pending" || sub.XMLURL == "" || sub.ConfirmURL == "" {
		t.Fatalf("unexpected preview: %+v", sub)
	}

	// Inspect exact validated XML before confirming.
	resp, xmlRaw := doJSON(t, http.MethodGet, srv.URL+sub.XMLURL, testReader, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(xmlRaw), "<ns0:registarSerie") {
		t.Fatalf("GET XML = %d: %s", resp.StatusCode, xmlRaw)
	}

	// Reader CANNOT confirm (must be 401).
	resp, _ = doJSON(t, http.MethodPost, srv.URL+sub.ConfirmURL, testReader, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reader confirm = %d, want 401", resp.StatusCode)
	}

	// Human approver confirms -> hits fake AT SOAP server -> returns validation code FAKE0001.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+sub.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approver confirm = %d: %s", resp.StatusCode, raw)
	}
	var confirmed Submission
	if err := json.Unmarshal(raw, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.Status != "sent" || confirmed.SeriesResponse == nil || confirmed.SeriesResponse.Series == nil || confirmed.SeriesResponse.Series.ValidationCode != "FAKE0001" {
		t.Fatalf("unexpected confirmed submission: %+v", confirmed)
	}

	// Confirming a second time returns 409 Conflict (sent once only).
	resp, _ = doJSON(t, http.MethodPost, srv.URL+sub.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("double confirm = %d, want 409", resp.StatusCode)
	}

	// XML preview is cleared after sending (404).
	resp, _ = doJSON(t, http.MethodGet, srv.URL+sub.XMLURL, testReader, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET XML after send = %d, want 404", resp.StatusCode)
	}

	// Reader queries AT SeriesWS live and sees the registered series.
	resp, raw = doJSON(t, http.MethodPost, srv.URL+"/v1/series/query", testReader, efatura.QuerySeriesRequest{Series: "A2026"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "FAKE0001") {
		t.Fatalf("query-series = %d: %s", resp.StatusCode, raw)
	}
}

func TestMCPEndToEndAndNoConfirmTool(t *testing.T) {
	srv, _ := setupTestService(t)

	// Approver token must be rejected on /mcp (MCP takes reader token only).
	resp, _ := doJSON(t, http.MethodPost, srv.URL+"/mcp", testApprover, map[string]any{})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("approver on /mcp = %d, want 401", resp.StatusCode)
	}

	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + "/mcp",
		HTTPClient: &http.Client{Transport: toEfaturad{find: at(srv.URL+"/mcp", testReader)}},
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect: %v", err)
	}
	defer cs.Close()

	tools := map[string]bool{}
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		tools[tool.Name] = true
	}

	// Must expose offline tools, query, and prepare_* tools, but NEVER confirm or raw XML download.
	for _, want := range []string{
		"efatura_list_codes",
		"efatura_get_list",
		"efatura_validate_nif",
		"efatura_format_atcud",
		"efatura_encode_qrcode",
		"efatura_parse_qrcode",
		"efatura_query_series",
		"efatura_prepare_register_series",
		"efatura_prepare_register_invoice",
		"efatura_list_submissions",
		"efatura_get_submission",
	} {
		if !tools[want] {
			t.Errorf("expected MCP tool %q, not found", want)
		}
	}
	for _, forbidden := range []string{"efatura_confirm_submission", "efatura_get_submission_xml"} {
		if tools[forbidden] {
			t.Errorf("forbidden MCP tool %q was exposed", forbidden)
		}
	}

	// Call efatura_format_atcud over MCP.
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "efatura_format_atcud",
		Arguments: map[string]any{"validationCode": "JJJ12345", "sequence": 7},
	})
	if err != nil || res.IsError {
		t.Fatalf("MCP format_atcud failed: err=%v res=%+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(raw), "JJJ12345-7") {
		t.Fatalf("unexpected MCP format_atcud result: %s", raw)
	}
}

func TestOpenAPIGeneration(t *testing.T) {
	s, _ := newService(nil, efatura.EnvTest, testReader, testApprover, slog.New(slog.DiscardHandler))
	b31, err := json.Marshal(s.api.OpenAPI())
	if err != nil || !strings.Contains(string(b31), `"3.1.0"`) {
		t.Fatalf("OpenAPI 3.1 failed: %v", err)
	}
	b30, err := s.api.OpenAPI().Downgrade()
	if err != nil || !strings.Contains(string(b30), `"3.0.3"`) {
		t.Fatalf("OpenAPI 3.0.3 downgrade failed: %v", err)
	}
}

func TestOfflineModeAndFatcoreConfirm(t *testing.T) {
	// Offline service: tools & previews work, live AT calls return 409 and keep preview pending.
	_, h := newService(nil, efatura.EnvTest, testReader, testApprover, slog.New(slog.DiscardHandler))
	offSrv := httptest.NewServer(h)
	defer offSrv.Close()

	resp, _ := doJSON(t, http.MethodPost, offSrv.URL+"/v1/series/query", testReader, efatura.QuerySeriesRequest{})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("offline query-series = %d, want 409", resp.StatusCode)
	}

	invReq := efatura.RegisterInvoiceRequest{
		AuditFileVersion:          "1.04_01",
		TaxRegistrationNumber:     "599999993",
		TaxEntity:                 "Global",
		SoftwareCertificateNumber: 1234,
		InvoiceData: efatura.InvoiceData{
			InvoiceHeader: efatura.InvoiceHeader{
				InvoiceNo: "FT A2026/1", ATCUD: "JJJ12345-1", InvoiceDate: "2026-03-15",
				InvoiceType: "FT", CustomerTaxID: "999999990", CustomerTaxIDCountry: "PT",
			},
			DocumentStatus:  efatura.InvoiceStatus{Status: "N", Date: "2026-03-15T10:30:00"},
			HashCharacters:  "AbCd",
			SystemEntryDate: "2026-03-15T10:30:00",
			LineSummary: []efatura.InvoiceLineSummary{{
				TaxPointDate: "2026-03-15", DebitCreditIndicator: "C", Amount: "100.00",
				Tax: efatura.Tax{TaxType: "IVA", TaxCountryRegion: "PT", TaxCode: "NOR", TaxPercentage: "23.00"},
			}},
			DocumentTotals: efatura.DocumentTotals{TaxPayable: "23.00", NetTotal: "100.00", GrossTotal: "123.00"},
		},
	}

	resp, raw := doJSON(t, http.MethodPost, offSrv.URL+"/v1/submissions/invoices/register", testReader, invReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("offline prepare invoice = %d: %s", resp.StatusCode, raw)
	}
	var offSub Submission
	if err := json.Unmarshal(raw, &offSub); err != nil {
		t.Fatal(err)
	}
	if offSub.Environment != "offline" {
		t.Fatalf("offline env = %q, want offline", offSub.Environment)
	}
	// Confirm in offline mode returns 409 and keeps the preview pending.
	resp, _ = doJSON(t, http.MethodPost, offSrv.URL+offSub.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("offline confirm = %d, want 409", resp.StatusCode)
	}

	// Online service: prepare + confirm RegisterInvoice against fake AT SOAP server.
	onSrv, f := setupTestService(t)
	resp, raw = doJSON(t, http.MethodPost, onSrv.URL+"/v1/submissions/invoices/register", testReader, invReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("online prepare invoice = %d: %s", resp.StatusCode, raw)
	}
	var sub Submission
	_ = json.Unmarshal(raw, &sub)
	resp, raw = doJSON(t, http.MethodPost, onSrv.URL+sub.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("online confirm invoice = %d: %s", resp.StatusCode, raw)
	}
	var sent Submission
	_ = json.Unmarshal(raw, &sent)
	if sent.Status != "sent" || sent.FatcoreResponse == nil || !sent.FatcoreResponse.OK() || f.Documents != 1 {
		t.Fatalf("unexpected invoice confirmation: %+v (docs=%d)", sent, f.Documents)
	}

	// Prepare + confirm DocumentosTransporte -> returns ATDocCodeID.
	tReq := efatura.SendTransportDocRequest{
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
	}
	resp, raw = doJSON(t, http.MethodPost, onSrv.URL+"/v1/submissions/transport/send", testReader, tReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare transport = %d: %s", resp.StatusCode, raw)
	}
	var tSub Submission
	_ = json.Unmarshal(raw, &tSub)
	resp, raw = doJSON(t, http.MethodPost, onSrv.URL+tSub.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm transport = %d: %s", resp.StatusCode, raw)
	}
	var tSent Submission
	_ = json.Unmarshal(raw, &tSent)
	if tSent.Status != "sent" || tSent.TransportResponse == nil || !tSent.TransportResponse.OK() || tSent.TransportResponse.ATDocCodeID == "" {
		t.Fatalf("unexpected transport confirmation: %+v", tSent)
	}
}

func TestAdversarialEfaturadHardening(t *testing.T) {
	onSrv, _ := setupTestService(t)

	// 1. Lowercase "bearer" scheme accepted.
	req, _ := http.NewRequest(http.MethodGet, onSrv.URL+"/v1/lists", nil)
	req.Header.Set("Authorization", "bearer "+testReader)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lowercase bearer = %d, want 200", resp.StatusCode)
	}

	// 2. 422/400 validation errors must never echo caller values, dotted unexpected keys, or oversized numbers.
	resp, raw := doJSON(t, http.MethodPost, onSrv.URL+"/v1/tools/nif/validate", testReader, map[string]any{
		"nif":               "599999993",
		"SECRET501442600.x": "value",
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("unexpected dotted property = %d, want 422: %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "SECRET501442600") {
		t.Fatalf("422 echoed dotted unexpected property key: %s", raw)
	}
	reqBigNum, _ := http.NewRequest(http.MethodPost, onSrv.URL+"/v1/tools/atcud/format", strings.NewReader(`{"validationCode":"ABCD1234","sequence":215999992000000000000000000000}`))
	reqBigNum.Header.Set("Authorization", "Bearer "+testReader)
	reqBigNum.Header.Set("Content-Type", "application/json")
	respBigNum, err := http.DefaultClient.Do(reqBigNum)
	if err != nil {
		t.Fatal(err)
	}
	rawBigNum, _ := io.ReadAll(respBigNum.Body)
	respBigNum.Body.Close()
	if strings.Contains(string(rawBigNum), "215999992") {
		t.Fatalf("oversized int leaked in %d response: %s", respBigNum.StatusCode, rawBigNum)
	}

	// 3. /mcp enforces 1 MiB body limit (2 MiB payload gets 413).
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"efatura_validate_nif","arguments":{"nif":"` + strings.Repeat("1", 2<<20) + `"}}}`
	mcpReq, _ := http.NewRequest(http.MethodPost, onSrv.URL+"/mcp", strings.NewReader(big))
	mcpReq.Header.Set("Authorization", "Bearer "+testReader)
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("2 MiB /mcp = %d, want 413", mcpResp.StatusCode)
	}

	// 4. Approver can cancel single or all pending submissions (eliminating reader queue flood lockout).
	regReq := efatura.RegisterSeriesRequest{
		Series: "C2026", SeriesType: "N", DocClass: "SI", DocType: "FT",
		InitialSeq: "1", ExpectedStartDate: "2026-01-01", SoftwareCertNumber: 0, ProcessingMethod: "PI",
	}
	resp, raw = doJSON(t, http.MethodPost, onSrv.URL+"/v1/submissions/series/register", testReader, regReq)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare = %d: %s", resp.StatusCode, raw)
	}
	var sub1 Submission
	_ = json.Unmarshal(raw, &sub1)

	// Reader cannot delete submissions (401).
	resp, _ = doJSON(t, http.MethodDelete, onSrv.URL+"/v1/submissions/"+sub1.ID, testReader, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reader DELETE submission = %d, want 401", resp.StatusCode)
	}
	// Approver deletes single submission (200).
	resp, _ = doJSON(t, http.MethodDelete, onSrv.URL+"/v1/submissions/"+sub1.ID, testApprover, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approver DELETE submission = %d, want 200", resp.StatusCode)
	}
	// Approver clears all pending submissions (200).
	_, _ = doJSON(t, http.MethodPost, onSrv.URL+"/v1/submissions/series/register", testReader, regReq)
	resp, raw = doJSON(t, http.MethodDelete, onSrv.URL+"/v1/submissions", testApprover, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"deleted":1`) {
		t.Fatalf("approver DELETE /v1/submissions = %d: %s", resp.StatusCode, raw)
	}
}
