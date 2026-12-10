package main

import (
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
	_, f, base, logBuf, ctx := testEfaturadApp(t)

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

	// 1. Before connecting: state says connected=false, never leaks tokens, and preparing is refused (409).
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
	resp, body := doJSON(t, http.MethodPost, base+"/v1/submissions/series/register", testReader, regPayload)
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

	// 3. Valid credentials with DER binary cert via atPublicKeyBase64 connect cleanly and return approver token.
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
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("connect Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
	var connOut struct{ Token string }
	_ = json.Unmarshal(body, &connOut)
	if connOut.Token != testApprover {
		t.Fatalf("connect token mismatch")
	}

	// 4. Re-entry checks while connected: different user -> 409, wrong password -> 403, matching -> 200.
	resp, _ = postConnect(map[string]any{"user": "501442600/1", "password": appATPass})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("re-entry with other user = %d, want 409", resp.StatusCode)
	}
	resp, _ = postConnect(map[string]any{"user": appATUser, "password": appWrongPass})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("re-entry with wrong password = %d, want 403", resp.StatusCode)
	}
	resp, body = postConnect(map[string]any{"user": appATUser, "password": appATPass})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), testApprover) {
		t.Errorf("re-entry with matching credentials = %d %s, want 200", resp.StatusCode, body)
	}

	// 5. Reader prepares two submissions -> human inspects XML + confirms first -> completed clear keeps second pending!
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

	// GET /v1/app requires approver token (reader gets 401).
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/app", testReader, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /v1/app with reader = %d, want 401", resp.StatusCode)
	}
	resp, body = doJSON(t, http.MethodGet, base+"/v1/app", testApprover, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), sub1.ID) {
		t.Fatalf("GET /v1/app with approver = %d %s", resp.StatusCode, body)
	}

	// XML preview sets Cache-Control: no-store.
	xmlReq, _ := http.NewRequest(http.MethodGet, base+sub1.XMLURL, nil)
	xmlReq.Header.Set("Authorization", "Bearer "+testApprover)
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
	resp, body = doJSON(t, http.MethodPost, base+sub1.ConfirmURL, testApprover, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "FAKE0001") {
		t.Fatalf("confirm sub1 = %d %s", resp.StatusCode, body)
	}

	// DELETE /v1/submissions?completed=true clears sub1 (sent) while keeping sub2 (pending).
	resp, body = doJSON(t, http.MethodDelete, base+"/v1/submissions?completed=true", testApprover, nil)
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
	resp, body = doJSON(t, http.MethodDelete, base+"/v1/submissions?all=true", testApprover, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"deleted":1`) {
		t.Fatalf("clear all = %d %s", resp.StatusCode, body)
	}

	// 6. Disconnect rotates approver token and clears session.
	resp, _ = doJSON(t, http.MethodPost, base+"/v1/app/disconnect", testApprover, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("disconnect = %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, base+"/v1/app", testApprover, nil)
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
	if conn2.Token == "" || conn2.Token == testApprover {
		t.Fatalf("expected fresh rotated approver token after disconnect")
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

	// Ensure real password never entered any log line.
	if strings.Contains(logBuf.String(), appATPass) {
		t.Fatal("AT password leaked into logs")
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

	// Second efaturad app detects running instance via HMAC proof-of-life.
	var out2 bytes.Buffer
	if err := runApp(context.Background(), slog.New(slog.DiscardHandler), []string{"--addr", "127.0.0.1:0", "--no-browser"}, &out2); err != nil {
		t.Fatalf("second runApp: %v", err)
	}
	if !strings.Contains(out2.String(), "já estava aberto") {
		t.Errorf("second runApp output = %q, want 'já estava aberto'", out2.String())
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
