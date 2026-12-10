package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/efatura"
	"github.com/opengovpt/efatura/efaturad/internal/fake"
)

const (
	appATUser    = "599999993/1"
	appATPass    = "at-secret-pass-7391"
	appWrongPass = "at-wrong-pass-8842"
)

func testEfaturadApp(t *testing.T) (*app, *fake.Server, string, *bytes.Buffer, context.Context) {
	t.Helper()
	f, err := fake.New(appATUser, appATPass)
	if err != nil {
		t.Fatal(err)
	}
	atSrv := httptest.NewServer(f)
	t.Cleanup(atSrv.Close)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s, h := newService(nil, efatura.EnvTest, testReader, testApprover, logger)
	s.appMode = true
	ctx, quit := context.WithCancel(context.Background())
	t.Cleanup(quit)

	sURL, fURL, tURL := resolveATEndpoints(atSrv.URL, "", "", "")
	a := &app{
		s:            s,
		env:          efatura.EnvTest,
		seriesURL:    sURL,
		fatcoreURL:   fURL,
		transportURL: tURL,
		targetLabel:  atSrv.URL,
		customTarget: true,
		localTest:    true,
		reentryDelay: 10 * time.Millisecond, // fast in tests while exercising the penalty path
		log:          logger,
		quit:         quit,
		ending:       ctx.Done(),
	}
	a.routes()
	srv := httptest.NewServer(a.local(h))
	t.Cleanup(srv.Close)
	return a, f, srv.URL, &logBuf, ctx
}

func TestAppPageHeadersAndStaticAssets(t *testing.T) {
	_, _, base, _, _ := testEfaturadApp(t)
	for _, tc := range []struct {
		path string
		ct   string
		sub  string
	}{
		{"/", "text/html; charset=utf-8", "Autoridade Tributária"},
		{"/app.css", "text/css; charset=utf-8", ":focus-visible"},
		{"/app.js", "text/javascript; charset=utf-8", "'use strict'"},
	} {
		resp, err := http.Get(base + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", tc.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != tc.ct {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.ct)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != pagePolicy {
			t.Errorf("GET %s CSP = %q, want %q", tc.path, got, pagePolicy)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s nosniff = %q", tc.path, got)
		}
		if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
			t.Errorf("GET %s Referrer-Policy = %q", tc.path, got)
		}
		if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("GET %s CORP = %q", tc.path, got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q", tc.path, got)
		}
		if !strings.Contains(string(b), tc.sub) {
			t.Errorf("GET %s missing %q", tc.path, tc.sub)
		}
	}
	jsBytes, err := pageFiles.ReadFile("page/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsBytes, []byte("innerHTML")) || bytes.Contains(jsBytes, []byte("outerHTML")) {
		t.Error("app.js must use textContent only, never innerHTML/outerHTML")
	}
}

func TestAppLocalCSRFAndHostGuards(t *testing.T) {
	_, _, base, _, _ := testEfaturadApp(t)

	// DNS rebinding Host refused.
	req, _ := http.NewRequest(http.MethodGet, base+"/app/state", nil)
	req.Host = "evil.example:8080"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-loopback Host status = %d, want 403", resp.StatusCode)
	}

	// Foreign Origin refused.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/connect", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Efaturad-App", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin status = %d, want 403", resp.StatusCode)
	}

	// Cross-site Sec-Fetch-Site refused.
	req, _ = http.NewRequest(http.MethodGet, base+"/app/state", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site Sec-Fetch-Site status = %d, want 403", resp.StatusCode)
	}

	// Non-JSON Content-Type refused with 415.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/connect", strings.NewReader(`{"user":"x","password":"y"}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Efaturad-App", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain POST status = %d, want 415", resp.StatusCode)
	}

	// Missing X-Efaturad-App header refused with 403.
	req, _ = http.NewRequest(http.MethodPost, base+"/app/connect", strings.NewReader(`{"user":"x","password":"y"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("missing X-Efaturad-App status = %d, want 403", resp.StatusCode)
	}
}

func TestAppConnectConfirmClearDisconnectAndQuit(t *testing.T) {
	a, f, base, logBuf, ctx := testEfaturadApp(t)

	postConnect := func(payload any) (*http.Response, []byte) {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, base+"/app/connect", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Efaturad-App", "1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /app/connect: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}

	// 1. Before connecting: state says connected=false, never leaks tokens, preparing is refused (409),
	//    and verifyReentry / activateSession(nil) / skipProbe are all refused.
	stResp, err := http.Get(base + "/app/state?n=nonce1")
	if err != nil {
		t.Fatal(err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	if strings.Contains(string(stBody), testReader) || strings.Contains(string(stBody), testApprover) {
		t.Fatal("/app/state leaked a token")
	}
	if !strings.Contains(string(stBody), `"connected":false`) {
		t.Fatalf("expected connected=false before connect, got %s", stBody)
	}

	// Deterministic B1 regression: re-entry or activateSession(nil) on disconnected service MUST NEVER return a token.
	if tok, status, _ := a.s.verifyReentry(appATUser, appATPass); status != http.StatusConflict || tok != "" {
		t.Fatalf("verifyReentry on disconnected service = (%d, %q), want (409, \"\")", status, tok)
	}
	if tok, status, _ := a.s.activateSession(nil, appATUser, appATPass); status != http.StatusConflict || tok != "" {
		t.Fatalf("activateSession(nil) = (%d, %q), want (409, \"\")", status, tok)
	}
	// First connect without AT public key must return 400 naming the missing key (not 409).
	resp, body := postConnect(map[string]any{
		"user":     appATUser,
		"password": appATPass,
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "ChavePublicaAT.cer") {
		t.Fatalf("first connect without AT public key = %d %s, want 400 naming ChavePublicaAT.cer", resp.StatusCode, body)
	}
	// S2 regression: untrusted skipProbe JSON field is rejected (400).
	resp, _ = postConnect(map[string]any{
		"user":           appATUser,
		"password":       appWrongPass,
		"atPublicKeyPEM": string(f.CertPEM),
		"skipProbe":      true,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("untrusted skipProbe field = %d, want 400", resp.StatusCode)
	}

	regPayload := map[string]any{
		"series":             "A2026",
		"seriesType":         "N",
		"docClass":           "SI",
		"docType":            "FT",
		"initialSeq":         "1",
		"expectedStartDate":  "2026-01-01",
		"softwareCertNumber": 1234,
		"processingMethod":   "PI",
	}
	resp, body = doJSON(t, http.MethodPost, base+"/v1/submissions/series/register", testReader, regPayload)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("prepare before connect = %d %s, want 409", resp.StatusCode, body)
	}

	// 2. Wrong password rejected by fake AT probe (403) without leaking password.
	resp, body = postConnect(map[string]any{
		"user":           appATUser,
		"password":       appWrongPass,
		"atPublicKeyPEM": string(f.CertPEM),
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong AT password = %d %s, want 403", resp.StatusCode, body)
	}
	if strings.Contains(string(body), appWrongPass) || strings.Contains(logBuf.String(), appWrongPass) {
		t.Fatal("wrong AT password leaked into response or log")
	}

	// 3. Valid credentials with DER binary cert via atPublicKeyBase64 connect cleanly and mint a FRESH approver token.
	blk, _ := pem.Decode(f.CertPEM)
	if blk == nil {
		t.Fatal("failed to decode fake cert PEM")
	}
	resp, body = postConnect(map[string]any{
		"user":              appATUser,
		"password":          appATPass,
		"atPublicKeyBase64": base64.StdEncoding.EncodeToString(blk.Bytes),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid connect = %d %s, want 200", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("connect headers missing: cc=%q nosniff=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("X-Content-Type-Options"))
	}
	var connOut struct{ Token string }
	_ = json.Unmarshal(body, &connOut)
	if connOut.Token == "" || connOut.Token == testApprover || connOut.Token == testReader {
		t.Fatalf("fresh connect must mint a brand-new approver token distinct from pre-connect token")
	}
	approver1 := connOut.Token

	// 4. S1 regression: re-entry mismatch returns identical 403 for wrong user AND wrong password (no username enumeration),
	//    and matching credentials succeed and reset failure counter.
	respOther, bodyOther := postConnect(map[string]any{"user": "501442600/1", "password": appATPass})
	respBadPW, bodyBadPW := postConnect(map[string]any{"user": appATUser, "password": appWrongPass})
	if respOther.StatusCode != http.StatusForbidden || respBadPW.StatusCode != http.StatusForbidden || string(bodyOther) != string(bodyBadPW) {
		t.Errorf("re-entry mismatch must not enumerate username: other=(%d %s) badpw=(%d %s)",
			respOther.StatusCode, bodyOther, respBadPW.StatusCode, bodyBadPW)
	}
	resp, body = postConnect(map[string]any{"user": appATUser, "password": appATPass})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), approver1) {
		t.Errorf("re-entry with matching credentials = %d %s, want 200", resp.StatusCode, body)
	}

	// 5. Reader prepares two submissions -> human inspects XML + confirms first -> ?completed=true keeps second pending.
	resp, body = doJSON(t, http.MethodPost, base+"/v1/submissions/series/register", testReader, regPayload)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare 1 = %d %s", resp.StatusCode, body)
	}
	var sub1 Submission
	_ = json.Unmarshal(body, &sub1)

	regPayload2 := map[string]any{
		"series":             "B2026",
		"seriesType":         "N",
		"docClass":           "SI",
		"docType":            "FT",
		"initialSeq":         "1",
		"expectedStartDate":  "2026-01-01",
		"softwareCertNumber": 1234,
		"processingMethod":   "PI",
	}
	resp, body = doJSON(t, http.MethodPost, base+"/v1/submissions/series/register", testReader, regPayload2)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prepare 2 = %d %s", resp.StatusCode, body)
	}
	var sub2 Submission
	_ = json.Unmarshal(body, &sub2)

	// GET /v1/app requires approver token (reader gets 401; pre-connect token gets 401).
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/app", testReader, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/app with reader = %d, want 401", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/app", testApprover, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/app with stale pre-connect token = %d, want 401", resp.StatusCode)
	}
	resp, body = doJSON(t, http.MethodGet, base+"/v1/app", approver1, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), sub1.ID) {
		t.Fatalf("GET /v1/app with approver = %d %s", resp.StatusCode, body)
	}

	// XML preview sets Cache-Control: no-store.
	xmlReq, _ := http.NewRequest(http.MethodGet, base+sub1.XMLURL, nil)
	xmlReq.Header.Set("Authorization", "Bearer "+approver1)
	xmlResp, err := http.DefaultClient.Do(xmlReq)
	if err != nil {
		t.Fatal(err)
	}
	xmlBytes, _ := io.ReadAll(xmlResp.Body)
	xmlResp.Body.Close()
	if xmlResp.StatusCode != http.StatusOK || xmlResp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(string(xmlBytes), "<serie>A2026</serie>") {
		t.Fatalf("XML preview unexpected: %d cc=%q body=%s", xmlResp.StatusCode, xmlResp.Header.Get("Cache-Control"), xmlBytes)
	}

	// Confirm sub1 -> FAKE0001 returned.
	resp, body = doJSON(t, http.MethodPost, base+sub1.ConfirmURL, approver1, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "FAKE0001") {
		t.Fatalf("confirm sub1 = %d %s", resp.StatusCode, body)
	}

	// DELETE /v1/submissions?completed=true clears sub1 (sent) while keeping sub2 (pending).
	resp, body = doJSON(t, http.MethodDelete, base+"/v1/submissions?completed=true", approver1, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) {
		t.Fatalf("clear completed = %d %s", resp.StatusCode, body)
	}
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/submissions/"+sub1.ID, testReader, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("cleared sent sub1 still exists: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/submissions/"+sub2.ID, testReader, nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("pending sub2 was wrongly removed by ?completed=true: %d", resp.StatusCode)
	}

	// DELETE /v1/submissions?all=true clears remaining pending sub2 too.
	resp, body = doJSON(t, http.MethodDelete, base+"/v1/submissions?all=true", approver1, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) {
		t.Fatalf("clear all = %d %s", resp.StatusCode, body)
	}

	// 6. S1 lockout test: 5 consecutive failed re-entries trigger 429 lockout (even for the right password).
	for i := 0; i < maxReentryFailures-1; i++ {
		rFail, _ := postConnect(map[string]any{"user": appATUser, "password": appWrongPass})
		if rFail.StatusCode != http.StatusForbidden {
			t.Fatalf("failure %d = %d, want 403", i+1, rFail.StatusCode)
		}
	}
	rLock, _ := postConnect(map[string]any{"user": appATUser, "password": appWrongPass})
	if rLock.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("5th consecutive failure = %d, want 429", rLock.StatusCode)
	}
	rDuringLock, _ := postConnect(map[string]any{"user": appATUser, "password": appATPass})
	if rDuringLock.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("re-entry during lockout = %d, want 429", rDuringLock.StatusCode)
	}

	// 7. Disconnect rotates approver token and clears session + lockout.
	resp, _ = doJSON(t, http.MethodPost, base+"/v1/app/disconnect", approver1, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("disconnect = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/app", approver1, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old approver token after disconnect = %d, want 401", resp.StatusCode)
	}

	// Reconnect -> gets new rotated approver token -> POST /v1/app/quit shuts down cleanly.
	resp, body = postConnect(map[string]any{
		"user":           appATUser,
		"password":       appATPass,
		"atPublicKeyPEM": string(f.CertPEM),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reconnect = %d %s", resp.StatusCode, body)
	}
	var conn2 struct{ Token string }
	_ = json.Unmarshal(body, &conn2)
	if conn2.Token == "" || conn2.Token == approver1 || conn2.Token == testApprover {
		t.Fatalf("expected fresh rotated approver token after disconnect + reconnect")
	}
	resp, _ = doJSON(t, http.MethodPost, base+"/v1/app/quit", conn2.Token, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v1/app/quit = %d, want 204", resp.StatusCode)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("POST /v1/app/quit did not cancel context")
	}

	if strings.Contains(logBuf.String(), appATPass) {
		t.Fatal("AT password leaked into logs")
	}
}

// Regression test for B1 (re-entry vs disconnect race), S3 (prepare vs disconnect race),
// and MCP SDK error scrubbing.
func TestAppSecurityRacesAndMCPScrubbing(t *testing.T) {
	a, f, base, _, _ := testEfaturadApp(t)
	a.reentryDelay = 0

	// 1. S3 regression: concurrent prepare and disconnect must NEVER leave a surviving or "offline" preview after disconnect.
	pubKey, err := efatura.ParseATPublicKey(f.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := efatura.NewClient(efatura.Config{
		Environment: efatura.EnvProd,
		SeriesURL:   a.seriesURL,
		FatcoreURL:  a.fatcoreURL,
		Username:    appATUser,
		Password:    appATPass,
		ATPublicKey: pubKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	a.s.env = efatura.EnvProd

	for round := 0; round < 50; round++ {
		tok, st, _ := a.s.activateSession(cli, appATUser, appATPass)
		if st != http.StatusOK || tok == "" {
			t.Fatalf("round %d activate failed: %d", round, st)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = a.s.addPrepared("SeriesWS", "registarSerie", []byte("<x/>"), sendSeries("registarSerie"))
		}()
		go func() {
			defer wg.Done()
			_ = a.s.disconnectApp()
		}()
		wg.Wait()
		// After disconnectApp completes, zero submissions may remain.
		if rem := a.s.submissions.list(); len(rem) != 0 {
			t.Fatalf("round %d: preview survived disconnect: %+v", round, rem)
		}
	}

	// 2. B1 regression: race disconnectApp vs verifyReentry; no re-entry token may EVER remain valid
	//    after a subsequent fresh activateSession!
	for round := 0; round < 100; round++ {
		_, st, _ := a.s.activateSession(cli, appATUser, appATPass)
		if st != http.StatusOK {
			t.Fatalf("round %d activate: %d", round, st)
		}
		var captured string
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			tok, code, _ := a.s.verifyReentry(appATUser, appATPass)
			if code == http.StatusOK {
				captured = tok
			}
		}()
		go func() {
			defer wg.Done()
			_ = a.s.disconnectApp()
		}()
		wg.Wait()
		// Now the human connects fresh.
		humanTok, code, _ := a.s.activateSession(cli, appATUser, appATPass)
		if code != http.StatusOK || humanTok == "" {
			t.Fatalf("round %d human activate: %d", round, code)
		}
		if captured != "" && captured == humanTok {
			t.Fatalf("round %d: pre-disconnect re-entry token matched post-connect human token!", round)
		}
		_ = a.s.disconnectApp()
	}

	// 3. scrubMCPErrors blocks all MCP SDK error echoes (duplicate Method, _meta, initialize, malformed JSON).
	for _, tc := range []struct {
		name string
		body string
	}{
		{"malformed JSON", `{"jsonrpc":"2.0", NIF-509876543`},
		{"duplicate case-folded Method", `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","Method":"ping","params":{"name":5,"arguments":{"nif":"509876543"}}}`},
		{"bad _meta", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"efatura_validate_nif","_meta":5,"arguments":{"nif":"509876543"}}}`},
		{"string initialize params", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":"NIF-509876543"}`},
	} {
		req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+testReader)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode < 400 && !bytes.Contains(b, []byte(`"error"`)) {
			t.Errorf("%s expected HTTP 4xx or JSON-RPC error, got HTTP %d: %s", tc.name, resp.StatusCode, b)
		}
		if tc.name == "duplicate case-folded Method" && !bytes.Contains(b, []byte(`9007199254740993`)) {
			t.Errorf("64-bit JSON-RPC id was rounded: %s", b)
		}
		if strings.Contains(string(b), "509876543") {
			t.Errorf("%s leaked PII in MCP response (HTTP %d): %s", tc.name, resp.StatusCode, b)
		}
	}

	// Verify real SEP-2575 (2026-07-28) SSE streaming (subscriptions/listen) commits headers and
	// flushes notifications/subscriptions/acknowledged immediately without hanging.
	const sepMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	listenCtx, listenCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer listenCancel()
	listenReq, _ := http.NewRequestWithContext(listenCtx, http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{`+sepMeta+`,"notifications":{"toolsListChanged":true}}}`))
	listenReq.Header.Set("Content-Type", "application/json")
	listenReq.Header.Set("Accept", "application/json, text/event-stream")
	listenReq.Header.Set("Authorization", "Bearer "+testReader)
	listenReq.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	listenReq.Header.Set("Mcp-Method", "subscriptions/listen")
	listenResp, err := http.DefaultClient.Do(listenReq)
	if err != nil {
		t.Fatalf("subscriptions/listen hung or failed: %v", err)
	}
	if listenResp.StatusCode != http.StatusOK || !strings.HasPrefix(listenResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("listen: want 200 text/event-stream, got %d %q", listenResp.StatusCode, listenResp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(listenResp.Body)
	acked := false
	for sc.Scan() {
		if strings.Contains(sc.Text(), "notifications/subscriptions/acknowledged") {
			acked = true
			break
		}
	}
	if !acked {
		t.Fatalf("listen: acknowledged event not flushed before deadline: %v", sc.Err())
	}
	listenCancel()
	listenResp.Body.Close()

	// Verify 4xx JSON-RPC protocol negotiation (-32022) preserves 400 application/json, 64-bit id,
	// and data.supported while dropping caller-controlled data.requested and PII.
	badVer := "2099-NIF-509876543"
	negReq, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+badVer+`"}}}`))
	negReq.Header.Set("Content-Type", "application/json")
	negReq.Header.Set("Accept", "application/json, text/event-stream")
	negReq.Header.Set("Mcp-Protocol-Version", badVer)
	negReq.Header.Set("Mcp-Method", "tools/list")
	negReq.Header.Set("Authorization", "Bearer "+testReader)
	negResp, err := http.DefaultClient.Do(negReq)
	if err != nil {
		t.Fatalf("-32022 request: %v", err)
	}
	negBody, _ := io.ReadAll(negResp.Body)
	negResp.Body.Close()
	if negResp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(negResp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("-32022: want 400 application/json, got %d %q: %s", negResp.StatusCode, negResp.Header.Get("Content-Type"), negBody)
	}
	if strings.Contains(string(negBody), "509876543") {
		t.Fatalf("-32022 leaked requested version: %s", negBody)
	}
	if !strings.Contains(string(negBody), `"id":9007199254740993`) {
		t.Fatalf("-32022 lost 64-bit id: %s", negBody)
	}
	var negMsg struct {
		Error struct {
			Code int                        `json:"code"`
			Data map[string]json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(negBody, &negMsg); err != nil || negMsg.Error.Code != -32022 {
		t.Fatalf("-32022 bad JSON-RPC error: err=%v body=%s", err, negBody)
	}
	if _, ok := negMsg.Error.Data["supported"]; !ok {
		t.Fatalf("-32022 dropped data.supported: %s", negBody)
	}
	if _, ok := negMsg.Error.Data["requested"]; ok {
		t.Fatalf("-32022 kept data.requested: %s", negBody)
	}
}

func TestAppNoteLifecycleProofOfLifeAndMCPDiscovery(t *testing.T) {
	tmp := t.TempDir()
	origDir := noteDir
	noteDir = func() (string, error) { return tmp, nil }
	t.Cleanup(func() { noteDir = origDir })

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	var out1 bytes.Buffer
	errCh1 := make(chan error, 1)
	go func() {
		errCh1 <- runApp(ctx1, slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, &out1)
	}()

	var n1 note
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		n1, err = readNote()
		if err == nil {
			if _, ok := running(context.Background(), n1); ok {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if n1.Token == "" {
		t.Fatalf("app.json note never became live; out=%s", out1.String())
	}

	if runtime.GOOS != "windows" {
		p, _ := notePath()
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("app.json perms = %04o, want 0600", perm)
		}
	}

	// Second efaturad app with SAME env detects running instance via HMAC proof-of-life.
	var out2 bytes.Buffer
	if err := runApp(context.Background(), slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, &out2); err != nil {
		t.Fatalf("second runApp: %v", err)
	}
	if !strings.Contains(out2.String(), "já estava aberto") {
		t.Errorf("second runApp output = %q, want 'já estava aberto'", out2.String())
	}

	// N2 regression: second efaturad app with DIFFERENT --env, --at, individual URL override, or --no-probe refuses!
	for _, mismatched := range [][]string{
		{"--env", "prod", "--no-browser"},
		{"--at", "http://127.0.0.1:8081", "--no-browser"},
		{"--transport-url", "http://127.0.0.1:8081", "--no-browser"},
		{"--no-probe", "--no-browser"},
	} {
		if err := runApp(context.Background(), slog.New(slog.DiscardHandler), mismatched, io.Discard); err == nil {
			t.Fatalf("second runApp(%v) silently attached to running --env test instance", mismatched)
		}
	}

	// Refuse --env prod combined with partial AT URL overrides (non-overridden services would hit real production AT).
	for _, partialProd := range [][]string{
		{"--env", "prod", "--series-url", "http://127.0.0.1:8081", "--no-browser"},
		{"--env", "prod", "--fatcore-url", "http://127.0.0.1:8081", "--transport-url", "http://127.0.0.1:8081", "--no-browser"},
	} {
		if err := runApp(context.Background(), slog.New(slog.DiscardHandler), partialProd, io.Discard); err == nil {
			t.Fatalf("runApp(%v) unexpectedly allowed partial URL overrides with --env prod", partialProd)
		}
	}

	// Zero-config MCP relay via fromNote works across app restart.
	rctx, rcancel := context.WithCancel(context.Background())
	defer rcancel()
	cTrans, sTrans := mcp.NewInMemoryTransports()
	relayDone := make(chan error, 1)
	go func() { relayDone <- relay(rctx, fromNote, sTrans) }()
	c := mcp.NewClient(&mcp.Implementation{Name: "efaturad-app-test", Version: "0"}, nil)
	cs, err := c.Connect(rctx, cTrans, nil)
	if err != nil {
		t.Fatalf("relay fromNote connect: %v", err)
	}
	res, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "efatura_list_codes"})
	if err != nil || res.IsError {
		t.Fatalf("relay fromNote call 1: err=%v res=%+v", err, res)
	}

	cancel1()
	if err := <-errCh1; err != nil {
		t.Fatalf("runApp 1 exit: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "efaturad", "app.json")); !os.IsNotExist(err) {
		t.Errorf("expected app.json to be removed after stop, stat err=%v", err)
	}

	ctx3, cancel3 := context.WithCancel(context.Background())
	defer cancel3()
	errCh3 := make(chan error, 1)
	go func() {
		errCh3 <- runApp(ctx3, slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, io.Discard)
	}()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if n3, err := readNote(); err == nil && n3.Token != n1.Token {
			if _, ok := running(context.Background(), n3); ok {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	res2, err := cs.CallTool(rctx, &mcp.CallToolParams{Name: "efatura_list_codes"})
	if err != nil || res2.IsError {
		t.Fatalf("relay fromNote after restart: err=%v res=%+v", err, res2)
	}
	cs.Close()
	rcancel()
	<-relayDone
	cancel3()
	<-errCh3

	// Impostor port without HMAC proof fails and never receives reader token.
	var sawToken bool
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "secret-note-token") || strings.Contains(r.URL.RawQuery, "secret-note-token") {
			sawToken = true
		}
		answer(w, http.StatusOK, openState{Efaturad: "fake", Proof: "wrong"})
	}))
	defer impostor.Close()
	if err := writeNote(note{URL: impostor.URL + "/mcp", Token: "secret-note-token"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fromNote(context.Background()); err == nil {
		t.Fatal("fromNote accepted impostor without valid HMAC proof")
	}
	if sawToken {
		t.Fatal("impostor received bearer token during liveness probe")
	}

	// Non-loopback --addr refused.
	if err := runApp(context.Background(), slog.New(slog.DiscardHandler), []string{"--addr", "0.0.0.0:8080", "--no-browser"}, io.Discard); err == nil {
		t.Fatal("runApp accepted non-loopback 0.0.0.0:8080")
	}

	// Busy default port falls back cleanly when --addr is omitted.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	origAddr := appAddr
	appAddr = busyLn.Addr().String()
	t.Cleanup(func() { appAddr = origAddr })
	_ = os.Remove(filepath.Join(tmp, "efaturad", "app.json"))
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	errCh4 := make(chan error, 1)
	go func() {
		errCh4 <- runApp(ctx4, slog.New(slog.DiscardHandler), []string{"--no-browser"}, io.Discard)
	}()
	deadline = time.Now().Add(5 * time.Second)
	var fellBack bool
	for time.Now().Before(deadline) {
		if n4, err := readNote(); err == nil && n4.URL != "http://"+busyLn.Addr().String()+"/mcp" {
			if _, ok := running(context.Background(), n4); ok {
				fellBack = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel4()
	<-errCh4
	if !fellBack {
		t.Fatal("runApp did not fall back to a free port when default appAddr was busy")
	}
}
