package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"runtime/debug"
	"strings"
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

const instructions = `These tools work with Portugal's Autoridade Tributária e Aduaneira (AT) e-Fatura (fatcorews) and Séries/ATCUD (SeriesWS) web services, plus Portaria n.º 195/2020 fiscal QR codes and ATCUD formatting.

Offline tools (code lists, NIF validation, ATCUD formatting, QR code encode/parse) answer immediately with no AT account needed. efatura_query_series reads communicated series directly from AT SeriesWS.

To send any write to AT (registering, finalizing or canceling a series, or registering, changing status or deleting invoices, work documents or payments), call the matching efatura_prepare_* tool. efaturad validates every field against AT's WSDL rules and returns a submission preview with its id, SHA-256, XML inspection address, and confirm address. Nothing reaches AT until a human confirms the preview with their own approver token at its confirm address: no MCP tool can confirm, and you must never ask for the approver token. efatura_get_submission then shows whether the submission was sent and what AT answered.

Taxpayer NIFs and invoice records are sensitive fiscal data: show the user only what the task requires.`

// maxBody bounds request bodies over HTTP and /mcp to 1 MiB.
const maxBody = 1 << 20

// approve marks HTTP operations that require the approver's token.
const approveMeta = "approve"

// Never echo caller input (values, unexpected property keys including dotted keys, or raw JSON unmarshal numbers) in validation errors.
func init() {
	huma.DefaultArrayNullable = false
	newError := huma.NewError
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		for _, e := range errs {
			var d *huma.ErrorDetail
			if errors.As(e, &d) {
				d.Value = nil
				if d.Message == "unexpected property" {
					// Always strip the entire unknown property name (which may itself contain dots).
					if strings.HasPrefix(d.Location, "body.") {
						d.Location = "body"
					} else {
						d.Location = ""
					}
				}
				if strings.Contains(d.Message, "cannot unmarshal") || strings.Contains(d.Message, "invalid character") {
					d.Message = "invalid JSON value"
				}
			}
		}
		if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
			if strings.Contains(msg, "cannot unmarshal") || strings.Contains(msg, "invalid character") {
				msg = "invalid JSON body"
			}
		}
		return newError(status, msg, errs...)
	}
}

type service struct {
	client      *efatura.Client // nil in --offline mode
	env         efatura.Environment
	reader      string
	approver    string
	submissions *submissionStore
	mux         *http.ServeMux
	api         huma.API
	mcp         *mcp.Server
	log         *slog.Logger
}

func newService(client *efatura.Client, env efatura.Environment, reader, approver string, log *slog.Logger) (*service, http.Handler) {
	mux := http.NewServeMux()
	cfg := huma.DefaultConfig("efaturad", version())
	cfg.Info.Description = "HTTP API (OpenAPI) and MCP server for Portugal's AT e-Fatura (fatcorews), Séries/ATCUD (SeriesWS) and Portaria n.º 195/2020 QR codes. Reads and offline tools answer immediately; mutating AT calls produce a validated XML preview that only a human with the approver token can confirm."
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

	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s.mcp }, nil)
	mux.Handle("/mcp", s.requireReader(limitBody(maxBody, mcpHandler)))

	return s, s.logging(mux)
}

func limitBody(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > limit {
			http.Error(w, "request body exceeds maximum allowed size", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *service) authMiddleware(ctx huma.Context, next func(huma.Context)) {
	op := ctx.Operation()
	if op == nil {
		next(ctx)
		return
	}
	needsApprover, _ := op.Metadata[approveMeta].(bool)
	tok := bearerToken(ctx.Header("Authorization"))
	if needsApprover {
		if !tokenMatch(tok, s.approver) {
			huma.WriteErr(s.api, ctx, http.StatusUnauthorized, "approver token required")
			return
		}
	} else {
		if !tokenMatch(tok, s.reader) && !tokenMatch(tok, s.approver) {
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
	if want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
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
			return toolError(huma.Error422UnprocessableEntity("validation failed", res.Errors...)), nil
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
	if s.client == nil {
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
