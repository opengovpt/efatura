package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/opengovpt/efatura"
)

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

const instructions = `These tools work with Portugal's Autoridade Tributária e Aduaneira (AT) e-Fatura (fatcorews), Séries/ATCUD (SeriesWS) and DocumentosTransporte web services, plus Portaria n.º 195/2020 fiscal QR codes and ATCUD formatting.

Offline tools (code lists, NIF validation, ATCUD formatting, QR code encode/parse) answer immediately with no AT account needed. efatura_query_series reads communicated series directly from AT SeriesWS.

To send any write to AT (registering, finalizing or canceling a series, registering, changing status or deleting invoices, work documents or payments, or communicating a transport guide), call the matching efatura_prepare_* tool. efaturad validates every field against AT's WSDL rules and returns a submission preview with its id, SHA-256, XML inspection address, and confirm address. Nothing reaches AT until a human confirms the preview with their own approver token at its confirm address (or on efaturad's browser page): no MCP tool can confirm, and you must never ask for the approver token. efatura_get_submission then shows whether the submission was sent and what AT answered.

Taxpayer NIFs and invoice records are sensitive fiscal data: show the user only what the task requires.`

// maxBody bounds request bodies over HTTP and /mcp to 1 MiB.
const maxBody = 1 << 20

// approveMeta marks HTTP operations that require the approver's token.
const approveMeta = "approve"

const (
	maxReentryFailures = 5
	reentryLockout     = time.Minute
)

// Never echo caller input (values, unexpected property keys including dotted keys, or raw JSON decode errors) in validation errors.
func init() {
	huma.DefaultArrayNullable = false
	newError := huma.NewError
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		for i, e := range errs {
			var d *huma.ErrorDetail
			if errors.As(e, &d) {
				d.Value = nil
				if d.Message == "unexpected property" {
					d.Location = "body"
				} else if isJSONDecodeError(d.Message) {
					d.Message = "invalid JSON value"
				}
			} else if e != nil && isJSONDecodeError(e.Error()) {
				errs[i] = &huma.ErrorDetail{Location: "body", Message: "invalid JSON value"}
			}
		}
		if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
			if isJSONDecodeError(msg) {
				msg = "invalid JSON body"
			}
		}
		return newError(status, msg, errs...)
	}
}

func isJSONDecodeError(s string) bool {
	return strings.HasPrefix(s, "json:") ||
		strings.Contains(s, "cannot unmarshal") ||
		strings.Contains(s, "invalid character") ||
		strings.Contains(s, "invalid escape") ||
		strings.Contains(s, "unexpected end of JSON") ||
		strings.Contains(s, "unexpected EOF")
}

type service struct {
	mu                 sync.RWMutex
	client             *efatura.Client // nil in --offline or before connecting on efaturad app's page
	user               string          // AT username active in efaturad app
	userHash           [32]byte        // SHA-256 of active AT username (constant-time re-entry comparison)
	passHash           [32]byte        // SHA-256 of active AT password (constant-time re-entry comparison)
	failedReentries    int
	reentryLockedUntil time.Time
	approver           string // freshly minted on every connect and rotated on every disconnect in efaturad app
	appMode            bool   // true when running under efaturad app
	env                efatura.Environment
	reader             string
	submissions        *submissionStore
	mux                *http.ServeMux
	unlogged           func(*http.Request) bool
	api                huma.API
	mcp                *mcp.Server
	log                *slog.Logger
}

func newService(client *efatura.Client, env efatura.Environment, reader, approver string, log *slog.Logger) (*service, http.Handler) {
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("efaturad", version())
	cfg.Info.Description = "HTTP API (OpenAPI) and MCP server for Portugal's AT e-Fatura (fatcorews), Séries/ATCUD (SeriesWS), DocumentosTransporte and Portaria n.º 195/2020 QR codes. Reads and offline tools answer immediately; mutating AT calls produce a validated XML preview that only a human with the approver token can confirm."
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer": {Type: "http", Scheme: "bearer"},
	}
	cfg.Security = []map[string][]string{{"bearer": {}}}
	api := humago.New(mux, cfg)

	s := &service{
		client:      client,
		env:         env,
		reader:      reader,
		approver:    approver,
		submissions: newSubmissionStore(),
		mux:         mux,
		api:         api,
		mcp: mcp.NewServer(&mcp.Implementation{Name: "efaturad", Version: version()},
			&mcp.ServerOptions{Instructions: instructions}),
		log: log,
	}

	s.api.UseMiddleware(s.authMiddleware)
	s.registerTools()
	s.registerSubmissions()

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		MaxRequestBodyBytes: maxBody,
	})
	mux.Handle("/mcp", s.requireReader(scrubMCPErrors(mcpHandler)))

	return s, s.logging(mux)
}

func (s *service) person() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.approver
}

func (s *service) hasSession() (user string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.user, s.client != nil
}

// verifyReentry checks credentials against an already-active efaturad app session atomically.
// If efaturad is not connected (including when a disconnect raced before this call), it refuses
// with 409 and never returns a token. Both username and password are checked in constant time and
// return an identical 403 on mismatch so the active username cannot be enumerated. After
// maxReentryFailures consecutive failures, re-entry locks out for reentryLockout (429).
func (s *service) verifyReentry(user, password string) (token string, status int, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return "", http.StatusConflict, "efaturad is not connected to AT; provide AT public key to connect"
	}
	now := time.Now()
	if now.Before(s.reentryLockedUntil) {
		return "", http.StatusTooManyRequests, "too many failed re-entry attempts; wait one minute before trying again"
	}
	uh := sha256.Sum256([]byte(user))
	ph := sha256.Sum256([]byte(password))
	uOK := subtle.ConstantTimeCompare(uh[:], s.userHash[:])
	pOK := subtle.ConstantTimeCompare(ph[:], s.passHash[:])
	if (uOK & pOK) != 1 {
		s.failedReentries++
		if s.failedReentries >= maxReentryFailures {
			s.reentryLockedUntil = now.Add(reentryLockout)
			s.failedReentries = 0
			return "", http.StatusTooManyRequests, "too many failed re-entry attempts; wait one minute before trying again"
		}
		return "", http.StatusForbidden, "invalid AT credentials for the active session"
	}
	s.failedReentries = 0
	s.reentryLockedUntil = time.Time{}
	return s.approver, http.StatusOK, ""
}

// activateSession installs a verified non-nil AT client on a disconnected efaturad app and always
// mints a brand-new approver token, ensuring no token held prior to this connect can ever authorize
// submissions under the new session. If another tab already activated a session concurrently, it
// delegates to constant-time re-entry verification without replacing the active client.
func (s *service) activateSession(c *efatura.Client, user, password string) (token string, status int, detail string) {
	if c == nil {
		return "", http.StatusConflict, "efaturad requires a verified AT client to connect"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil {
		now := time.Now()
		if now.Before(s.reentryLockedUntil) {
			return "", http.StatusTooManyRequests, "too many failed re-entry attempts; wait one minute before trying again"
		}
		uh := sha256.Sum256([]byte(user))
		ph := sha256.Sum256([]byte(password))
		if (subtle.ConstantTimeCompare(uh[:], s.userHash[:]) & subtle.ConstantTimeCompare(ph[:], s.passHash[:])) != 1 {
			s.failedReentries++
			if s.failedReentries >= maxReentryFailures {
				s.reentryLockedUntil = now.Add(reentryLockout)
				s.failedReentries = 0
				return "", http.StatusTooManyRequests, "too many failed re-entry attempts; wait one minute before trying again"
			}
			return "", http.StatusForbidden, "invalid AT credentials for the active session"
		}
		s.failedReentries = 0
		s.reentryLockedUntil = time.Time{}
		return s.approver, http.StatusOK, ""
	}
	s.client = c
	s.user = user
	s.userHash = sha256.Sum256([]byte(user))
	s.passHash = sha256.Sum256([]byte(password))
	s.failedReentries = 0
	s.reentryLockedUntil = time.Time{}
	s.approver = secret()
	return s.approver, http.StatusOK, ""
}

func (s *service) disconnectApp() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.submissions.sending() {
		return huma.Error409Conflict("a submission is on its way to AT: wait for it to finish before disconnecting")
	}
	s.client = nil
	s.user = ""
	s.userHash = [32]byte{}
	s.passHash = [32]byte{}
	s.failedReentries = 0
	s.reentryLockedUntil = time.Time{}
	s.approver = secret()
	s.submissions.clearAllNonSending()
	return nil
}

// addPrepared atomically verifies connection state (in appMode), computes the active environment label,
// and stores the prepared submission while holding s.mu.RLock so disconnectApp can never leave an
// orphaned preview behind or stamp a preview with "offline".
func (s *service) addPrepared(svc, op string, xmlBody []byte, send sendXMLFunc) (Submission, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.appMode && s.client == nil {
		return Submission{}, huma.Error409Conflict("efaturad is not connected to AT yet: a person sets AT credentials on efaturad's page")
	}
	env := "offline"
	if s.client != nil {
		if s.env == "" {
			env = string(efatura.EnvTest)
		} else {
			env = string(s.env)
		}
	}
	return s.submissions.add(svc, op, env, xmlBody, send)
}

// beginConfirm atomically verifies an active AT client and transitions submission id to "sending"
// while holding s.mu.RLock, so disconnectApp can never clear the client mid-take.
func (s *service) beginConfirm(id string) (*efatura.Client, *submissionEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.client == nil {
		if s.appMode {
			return nil, nil, huma.Error409Conflict("efaturad is not connected to AT yet: a person sets AT credentials on efaturad's page")
		}
		return nil, nil, huma.Error409Conflict("efaturad is running in offline mode with no AT credentials configured")
	}
	e, err := s.submissions.take(id)
	if err != nil {
		return nil, nil, err
	}
	return s.client, e, nil
}

// scrubMCPErrors enforces maxBody on POST /mcp and scrubs any MCP SDK error message on the way out
// without delaying streaming SSE responses (e.g. subscriptions/listen) or breaking JSON-RPC 4xx
// protocol negotiation (e.g. -32022 supported protocol versions).
func scrubMCPErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		if r.Body != nil {
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			if err != nil {
				http.Error(w, "invalid request body", http.StatusBadRequest)
				return
			}
			if int64(len(raw)) > maxBody {
				http.Error(w, "request body exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
				return
			}
			if !json.Valid(raw) {
				http.Error(w, "invalid JSON-RPC request", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		sw := &mcpScrubWriter{dst: w, header: make(http.Header), status: http.StatusOK}
		next.ServeHTTP(sw, r)
		sw.finish()
	})
}

type mcpScrubWriter struct {
	dst          http.ResponseWriter
	header       http.Header
	status       int
	wroteHeader  bool
	streamingSSE bool
	lineBuf      bytes.Buffer
	buf          bytes.Buffer
}

func (sw *mcpScrubWriter) Header() http.Header {
	if sw.streamingSSE {
		return sw.dst.Header()
	}
	return sw.header
}

func (sw *mcpScrubWriter) copyHeadersToDst() {
	for k, vv := range sw.header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		sw.dst.Header()[k] = append([]string(nil), vv...)
	}
}

func (sw *mcpScrubWriter) WriteHeader(code int) {
	if sw.wroteHeader {
		return
	}
	sw.wroteHeader = true
	sw.status = code
	ct := strings.ToLower(sw.header.Get("Content-Type"))
	if code < 400 && strings.Contains(ct, "text/event-stream") {
		sw.streamingSSE = true
		sw.copyHeadersToDst()
		sw.dst.WriteHeader(code)
	}
}

func (sw *mcpScrubWriter) Write(p []byte) (int, error) {
	if !sw.wroteHeader {
		sw.WriteHeader(http.StatusOK)
	}
	if !sw.streamingSSE {
		return sw.buf.Write(p)
	}
	_, _ = sw.lineBuf.Write(p)
	for {
		idx := bytes.IndexByte(sw.lineBuf.Bytes(), '\n')
		if idx < 0 {
			break
		}
		line := append([]byte(nil), sw.lineBuf.Next(idx+1)...)
		if _, err := sw.dst.Write(scrubSSELine(line)); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (sw *mcpScrubWriter) Flush() {
	if sw.streamingSSE {
		if f, ok := sw.dst.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (sw *mcpScrubWriter) finish() {
	if sw.streamingSSE {
		if sw.lineBuf.Len() > 0 {
			_, _ = sw.dst.Write(scrubSSELine(sw.lineBuf.Bytes()))
			sw.lineBuf.Reset()
		}
		if f, ok := sw.dst.(http.Flusher); ok {
			f.Flush()
		}
		return
	}
	sw.copyHeadersToDst()
	body := sw.buf.Bytes()
	ct := strings.ToLower(sw.header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		if sw.status >= 400 {
			if scrubbed, ok := scrubJSONRPCBytes(body); ok {
				sw.dst.WriteHeader(sw.status)
				_, _ = sw.dst.Write(scrubbed)
				return
			}
			sw.dst.Header().Set("Content-Type", "text/plain; charset=utf-8")
			sw.dst.Header().Set("X-Content-Type-Options", "nosniff")
			sw.dst.WriteHeader(sw.status)
			_, _ = io.WriteString(sw.dst, safeMCPHTTPStatus(sw.status)+"\n")
			return
		}
		if bytes.Contains(body, []byte(`"error"`)) {
			if scrubbed, ok := scrubJSONRPCBytes(body); ok {
				body = scrubbed
			}
		}
		sw.dst.WriteHeader(sw.status)
		_, _ = sw.dst.Write(body)
		return
	}
	if sw.status >= 400 {
		sw.dst.Header().Set("Content-Type", "text/plain; charset=utf-8")
		sw.dst.Header().Set("X-Content-Type-Options", "nosniff")
		sw.dst.WriteHeader(sw.status)
		_, _ = io.WriteString(sw.dst, safeMCPHTTPStatus(sw.status)+"\n")
		return
	}
	sw.dst.WriteHeader(sw.status)
	_, _ = sw.dst.Write(body)
}

func safeMCPHTTPStatus(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "invalid JSON-RPC request"
	case http.StatusMethodNotAllowed:
		return "method not allowed"
	case http.StatusRequestEntityTooLarge:
		return "request body exceeds maximum allowed size"
	case http.StatusUnsupportedMediaType:
		return "unsupported media type"
	case http.StatusNotAcceptable:
		return "not acceptable"
	default:
		if s := http.StatusText(code); s != "" {
			return strings.ToLower(s)
		}
		return "request error"
	}
}

func safeJSONRPCMessage(code int64) string {
	switch code {
	case -32700:
		return "parse error"
	case -32600:
		return "invalid request"
	case -32601:
		return "method not found"
	case -32602:
		return "invalid params"
	case -32603:
		return "internal error"
	case -32022:
		return "unsupported protocol version"
	default:
		return "JSON-RPC error"
	}
}

func scrubJSONRPCBytes(raw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return raw, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw, false
	}
	if !scrubJSONRPCValue(v) {
		return raw, false
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw, false
	}
	return out, true
}

func scrubJSONRPCValue(v any) bool {
	changed := false
	switch x := v.(type) {
	case map[string]any:
		if errObj, ok := x["error"].(map[string]any); ok {
			var code int64
			if num, ok := errObj["code"].(json.Number); ok {
				code, _ = num.Int64()
			}
			errObj["message"] = safeJSONRPCMessage(code)
			if code == -32022 {
				if data, ok := errObj["data"].(map[string]any); ok {
					if sup, ok := data["supported"]; ok {
						errObj["data"] = map[string]any{"supported": sup}
					} else {
						delete(errObj, "data")
					}
				} else {
					delete(errObj, "data")
				}
			} else {
				delete(errObj, "data")
			}
			changed = true
		}
	case []any:
		for _, item := range x {
			if scrubJSONRPCValue(item) {
				changed = true
			}
		}
	}
	return changed
}

func scrubSSELine(line []byte) []byte {
	hasLF := bytes.HasSuffix(line, []byte("\n"))
	body := bytes.TrimSuffix(line, []byte("\n"))
	hasCR := bytes.HasSuffix(body, []byte("\r"))
	body = bytes.TrimSuffix(body, []byte("\r"))
	if !bytes.HasPrefix(body, []byte("data:")) {
		return line
	}
	payload := bytes.TrimSpace(body[len("data:"):])
	if !bytes.Contains(payload, []byte(`"error"`)) {
		return line
	}
	scrubbed, ok := scrubJSONRPCBytes(payload)
	if !ok {
		return line
	}
	out := make([]byte, 0, len(scrubbed)+8)
	out = append(out, "data: "...)
	out = append(out, scrubbed...)
	if hasCR {
		out = append(out, '\r')
	}
	if hasLF {
		out = append(out, '\n')
	}
	return out
}

func (s *service) authMiddleware(ctx huma.Context, next func(huma.Context)) {
	op := ctx.Operation()
	if op == nil {
		next(ctx)
		return
	}
	needsApprover, _ := op.Metadata[approveMeta].(bool)
	tok := bearerToken(ctx.Header("Authorization"))
	approver := s.person()
	if needsApprover {
		if !tokenMatch(tok, approver) {
			ctx.SetHeader("WWW-Authenticate", `Bearer realm="efaturad"`)
			huma.WriteErr(s.api, ctx, http.StatusUnauthorized, "approver token required")
			return
		}
	} else {
		if !tokenMatch(tok, s.reader) && !tokenMatch(tok, approver) {
			ctx.SetHeader("WWW-Authenticate", `Bearer realm="efaturad"`)
			huma.WriteErr(s.api, ctx, http.StatusUnauthorized, "valid bearer token required")
			return
		}
	}
	next(ctx)
}

func (s *service) requireReader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// MCP strictly accepts only the reader token, never the approver token.
		if !tokenMatch(bearerToken(r.Header.Get("Authorization")), s.reader) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="efaturad"`)
			http.Error(w, "reader bearer token required", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *service) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		if s.unlogged != nil && s.unlogged(r) && rw.status < 400 {
			return
		}
		s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rw.status, "dur", time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func bearerToken(hdr string) string {
	const prefix = "bearer "
	if len(hdr) < len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(hdr[len(prefix):])
}

func tokenMatch(got, want string) bool {
	if want == "" {
		return false
	}
	gh := sha256.Sum256([]byte(got))
	wh := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(gh[:], wh[:]) == 1
}

// add registers an operation on Huma (HTTP + OpenAPI) and, when tool is true, as an MCP tool
// named efatura_<operation_id> with identical JSON Schema validation.
func add[I, O any](s *service, op huma.Operation, tool bool, readOnly, openWorld bool, run func(context.Context, *I) (*O, error)) {
	op.MaxBodyBytes = maxBody
	huma.Register(s.api, op, func(ctx context.Context, in *I) (*O, error) {
		out, err := run(ctx, in)
		return out, s.httpError(err)
	})
	if !tool {
		return
	}
	t := reflect.TypeFor[I]()
	body, hasBody := t.FieldByName("Body")
	if hasBody {
		t = body.Type
	}
	reg := s.api.OpenAPI().Components.Schemas
	inHint, outHint := op.OperationID+"Request", op.OperationID+"Response"
	rules := reg.Schema(t, false, inHint)
	result, _ := reflect.TypeFor[O]().FieldByName("Body")

	destructive := false
	inSchema := inlineSchema(reg, t, inHint)
	stripReadOnlyProps(inSchema)
	s.mcp.AddTool(&mcp.Tool{
		Name:         "efatura_" + strings.ReplaceAll(op.OperationID, "-", "_"),
		Title:        op.Summary,
		Description:  op.Description,
		InputSchema:  inSchema,
		OutputSchema: inlineSchema(reg, result.Type, outHint),
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    readOnly,
			IdempotentHint:  readOnly,
			DestructiveHint: &destructive,
			OpenWorldHint:   &openWorld,
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		in := new(I)
		target := any(in)
		if hasBody {
			target = reflect.ValueOf(in).Elem().FieldByName("Body").Addr().Interface()
		}
		args := req.Params.Arguments
		if len(args) > maxBody {
			return toolError(huma.Error413RequestEntityTooLarge("request body exceeds maximum allowed size")), nil
		}
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		var raw any
		if err := json.Unmarshal(args, &raw); err != nil {
			return toolError(huma.Error400BadRequest("the arguments are not valid JSON")), nil
		}
		res := &huma.ValidateResult{}
		huma.Validate(reg, rules, huma.NewPathBuffer(make([]byte, 0, 128), 0), huma.ModeWriteToServer, raw, res)
		if len(res.Errors) > 0 {
			se := huma.Error422UnprocessableEntity("validation failed", res.Errors...)
			var m *huma.ErrorModel
			if errors.As(se, &m) {
				for _, d := range m.Errors {
					if d != nil && d.Message == "unexpected property" {
						d.Location = ""
					}
				}
			}
			return toolError(se), nil
		}
		if err := json.Unmarshal(args, target); err != nil {
			return toolError(huma.Error400BadRequest("the arguments do not fit the tool's input")), nil
		}
		out, err := run(ctx, in)
		if err != nil {
			return toolError(s.httpError(err)), nil
		}
		b := reflect.ValueOf(out).Elem().FieldByName("Body").Interface()
		j, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content:           []mcp.Content{&mcp.TextContent{Text: string(j)}},
			StructuredContent: json.RawMessage(j),
		}, nil
	})
}

func toolError(err error) *mcp.CallToolResult {
	text := err.Error()
	var m *huma.ErrorModel
	if errors.As(err, &m) {
		if b, e := json.Marshal(m); e == nil {
			text = string(b)
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func (s *service) httpError(err error) error {
	if err == nil {
		return nil
	}
	var se huma.StatusError
	if errors.As(err, &se) {
		return err
	}
	var problems efatura.Problems
	if errors.As(err, &problems) {
		details := make([]error, len(problems))
		for i, p := range problems {
			details[i] = &huma.ErrorDetail{Location: p.Field, Message: p.Message}
		}
		return huma.Error422UnprocessableEntity("validation failed against AT schema rules", details...)
	}
	var fault *efatura.SOAPFault
	if errors.As(err, &fault) {
		return huma.Error502BadGateway(fault.Error())
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return huma.Error504GatewayTimeout("AT did not answer in time")
	}
	return huma.Error502BadGateway(fmt.Sprintf("AT: %v", err))
}

func (s *service) requireATClient() (*efatura.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.client == nil {
		if s.appMode {
			return nil, huma.Error409Conflict("efaturad is not connected to AT yet: a person sets AT credentials on efaturad's page")
		}
		return nil, huma.Error409Conflict("efaturad is running in offline mode with no AT credentials configured")
	}
	return s.client, nil
}

// inlineSchema returns the JSON Schema of t with all $ref entries resolved inline for MCP clients.
func inlineSchema(reg huma.Registry, t reflect.Type, hint string) map[string]any {
	var m map[string]any
	b, _ := json.Marshal(reg.Schema(t, false, hint))
	_ = json.Unmarshal(b, &m)
	defs := reg.Map()
	var walk func(any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok {
				if d, ok := defs[strings.TrimPrefix(ref, "#/components/schemas/")]; ok {
					var dm map[string]any
					b, _ := json.Marshal(d)
					_ = json.Unmarshal(b, &dm)
					return walk(dm)
				}
			}
			for k, e := range x {
				x[k] = walk(e)
			}
			return x
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
			return x
		}
		return v
	}
	walk(m)
	return m
}

func stripReadOnlyProps(schema map[string]any) {
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return
	}
	delete(props, "$schema")
}
