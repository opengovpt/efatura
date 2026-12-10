package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/efatura"
)

//go:embed page/index.html page/app.css page/app.js
var pageFiles embed.FS

// app is efaturad on a person's own computer: the loopback API and a local browser page where
// the person configures AT credentials (in memory only), inspects each prepared SOAP Body XML,
// and explicitly confirms or cancels it before anything is transmitted to AT.
type app struct {
	s            *service
	env          efatura.Environment
	seriesURL    string
	fatcoreURL   string
	transportURL string
	targetLabel  string
	customTarget bool
	localTest    bool
	configHash   string
	noProbe      bool
	reentryDelay time.Duration
	log          *slog.Logger
	quit         context.CancelFunc
	ending       <-chan struct{}
	trying       chan struct{}
}

var appAddr = "127.0.0.1:8080"

func runApp(ctx context.Context, log *slog.Logger, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	addr := fs.String("addr", appAddr, "where to listen, on this computer only; when omitted and busy, picks a free port")
	envName := fs.String("env", string(efatura.EnvTest), "AT environment: test (default) or prod")
	atBase := fs.String("at", "", "base URL for all three AT endpoints (shortcut for efaturad fake, e.g. http://127.0.0.1:8081)")
	seriesURL := fs.String("series-url", "", "override AT SeriesWS endpoint URL")
	fatcoreURL := fs.String("fatcore-url", "", "override AT fatcorews endpoint URL")
	transportURL := fs.String("transport-url", "", "override AT DocumentosTransporte endpoint URL")
	noProbe := fs.Bool("no-probe", false, "skip the initial SeriesWS read-only credential check (use only for WFA/WDT-only sub-users without WSE permission)")
	noBrowser := fs.Bool("no-browser", false, "do not open the page: print its address only")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("app takes no positional arguments")
	}
	if host, _, err := net.SplitHostPort(*addr); err != nil || !loopback(host) {
		return errors.New("efaturad app listens only on this computer, such as 127.0.0.1:8080; to serve a network, use efaturad serve behind TLS")
	}
	env := efatura.Environment(*envName)
	if env != efatura.EnvTest && env != efatura.EnvProd {
		return fmt.Errorf("unknown --env %q (use test or prod)", *envName)
	}
	sURL, fURL, tURL := resolveATEndpoints(*atBase, *seriesURL, *fatcoreURL, *transportURL)
	for _, u := range []string{sURL, fURL, tURL} {
		if u != "" {
			if err := checkMCPURL(u); err != nil {
				return fmt.Errorf("AT endpoint URL %q: %w", u, err)
			}
		}
	}

	custom := sURL != "" || fURL != "" || tURL != ""
	allCustom := sURL != "" && fURL != "" && tURL != ""
	if env == efatura.EnvProd && custom && !allCustom {
		return errors.New("refusing to mix --env prod with partial AT URL overrides (non-overridden services would hit production AT); use --env test, --at, or override all three URLs")
	}
	localTest := env != efatura.EnvProd && allCustom && isLoopbackURL(sURL) && isLoopbackURL(fURL) && isLoopbackURL(tURL)
	target := string(env)
	if *atBase != "" {
		target = *atBase
	} else if sURL != "" {
		target = sURL
	} else if fURL != "" {
		target = fURL
	} else if tURL != "" {
		target = tURL
	}
	cfgSum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%t", env, sURL, fURL, tURL, *noProbe)))
	cfgHash := hex.EncodeToString(cfgSum[:16])

	// efaturad app reads no AT account and no token from the environment; the browser it opens inherits none.
	for _, k := range []string{
		"AT_USER", "AT_PASSWORD", "AT_PUBLIC_KEY_FILE", "AT_CLIENT_CERT_FILE", "AT_CLIENT_KEY_FILE",
		"EFATURAD_TOKEN", "EFATURAD_APPROVER_TOKEN",
	} {
		_ = os.Unsetenv(k)
	}

	show := func(said, page string) {
		if *noBrowser {
			fmt.Fprintf(out, "\nefaturad: %s em %s, só neste computador. Abra esse endereço no seu navegador.\n", said, page)
			return
		}
		fmt.Fprintf(out, "\nefaturad: %s em %s, só neste computador. A página abre no seu navegador; se não abrir, abra esse endereço.\n", said, page)
		if err := openBrowser(page); err != nil {
			log.Warn("could not open the browser", "err", err.Error())
		}
	}

	if n, err := readNote(); err == nil {
		if page, st, ok := runningState(ctx, n); ok {
			if st.Env != string(env) || st.Target != target || st.CustomTarget != custom || st.ConfigHash != cfgHash {
				return fmt.Errorf("efaturad app is already running for %s (%s) at %s; stop it before starting one for %s (%s)",
					st.Env, st.Target, page, env, target)
			}
			show("já estava aberto", page)
			return nil
		}
	}

	ctx, quit := context.WithCancel(ctx)
	defer quit()
	s, h := newService(nil, env, secret(), secret(), log)
	s.appMode = true

	a := &app{
		s:            s,
		env:          env,
		seriesURL:    sURL,
		fatcoreURL:   fURL,
		transportURL: tURL,
		targetLabel:  target,
		customTarget: custom,
		localTest:    localTest,
		configHash:   cfgHash,
		noProbe:      *noProbe,
		reentryDelay: 500 * time.Millisecond,
		log:          log,
		quit:         quit,
		ending:       ctx.Done(),
	}
	a.routes()

	ln, err := net.Listen("tcp", *addr)
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "addr" })
	if err != nil && !given {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	at := ln.Addr().String()
	if err := writeNote(note{URL: "http://" + at + "/mcp", Token: s.reader}); err != nil {
		log.Warn("AIs on this computer will not find efaturad", "err", err.Error())
	}
	defer removeNote(s.reader)

	show("está aberto", "http://"+at+"/")
	fmt.Fprint(out, "Para terminar, feche esta janela ou escolha «Terminar o efaturad» na página.\n\n")
	return serveOn(ctx, log, ln, a.local(h))
}

func secret() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && loopback(u.Hostname())
}

func (a *app) local(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		foreign := !loopback(host)
		for _, origin := range r.Header.Values("Origin") {
			foreign = foreign || origin != "http://"+r.Host
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			if strings.HasPrefix(r.URL.Path, "/app/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				foreign = true
			}
		}
		if foreign {
			a.log.Warn("refused a request that was not this computer's own", "method", r.Method, "path", r.URL.Path)
			http.Error(w, "efaturad app answers only this computer", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func openBrowser(address string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	case "darwin":
		cmd = exec.Command("open", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

const pagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type (
	openState struct {
		Efaturad     string `json:"efaturad"`
		Env          string `json:"env"`
		Target       string `json:"target"`
		CustomTarget bool   `json:"customTarget"`
		LocalTest    bool   `json:"localTest"`
		ConfigHash   string `json:"configHash,omitempty"`
		Connected    bool   `json:"connected"`
		Proof        string `json:"proof,omitempty"`
	}
	appOut struct {
		CacheControl string `header:"Cache-Control"`
		Body         struct {
			User        string       `json:"user"`
			Env         string       `json:"env"`
			Target      string       `json:"target"`
			Program     string       `json:"program"`
			Submissions []Submission `json:"submissions"`
		}
	}
	none struct{}
)

func (a *app) routes() {
	a.trying = make(chan struct{}, 1)
	if a.reentryDelay == 0 {
		a.reentryDelay = 500 * time.Millisecond
	}
	file := func(pattern, name, contentType string) {
		b, err := pageFiles.ReadFile("page/" + name)
		if err != nil {
			panic(err)
		}
		a.s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Type", contentType)
			h.Set("Content-Security-Policy", pagePolicy)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			h.Set("Cache-Control", "no-store")
			_, _ = w.Write(b)
		})
	}
	file("GET /{$}", "index.html", "text/html; charset=utf-8")
	file("GET /app.css", "app.css", "text/css; charset=utf-8")
	file("GET /app.js", "app.js", "text/javascript; charset=utf-8")

	a.s.mux.HandleFunc("GET /app/state", func(w http.ResponseWriter, r *http.Request) {
		_, connected := a.s.hasSession()
		st := openState{
			Efaturad:     version(),
			Env:          string(a.env),
			Target:       a.targetLabel,
			CustomTarget: a.customTarget,
			LocalTest:    a.localTest,
			ConfigHash:   a.configHash,
			Connected:    connected,
		}
		if n := r.URL.Query().Get("n"); n != "" && len(n) <= 64 {
			st.Proof = proof(a.s.reader, n)
		}
		answer(w, http.StatusOK, st)
	})
	a.s.mux.HandleFunc("POST /app/connect", a.connect)

	a.s.unlogged = func(r *http.Request) bool {
		return r.Method == http.MethodGet && (r.URL.Path == "/app/state" || r.URL.Path == "/v1/app")
	}

	op := func(id, method, path string) huma.Operation {
		return huma.Operation{
			OperationID: id,
			Method:      method,
			Path:        path,
			Hidden:      true,
			Metadata:    map[string]any{approveMeta: true},
		}
	}
	add(a.s, op("app", http.MethodGet, "/v1/app"), false, true, false, func(ctx context.Context, _ *none) (*appOut, error) {
		user, ok := a.s.hasSession()
		if !ok {
			return nil, huma.Error409Conflict("efaturad is not connected to AT yet")
		}
		out := &appOut{CacheControl: "no-store"}
		out.Body.User = user
		out.Body.Env = string(a.env)
		out.Body.Target = a.targetLabel
		out.Body.Program = program()
		out.Body.Submissions = a.s.submissions.list()
		return out, nil
	})
	add(a.s, op("app-disconnect", http.MethodPost, "/v1/app/disconnect"), false, false, false, func(ctx context.Context, _ *none) (*none, error) {
		if err := a.s.disconnectApp(); err != nil {
			return nil, err
		}
		return &none{}, nil
	})
	add(a.s, op("app-quit", http.MethodPost, "/v1/app/quit"), false, false, false, func(ctx context.Context, _ *none) (*none, error) {
		a.quit()
		return &none{}, nil
	})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *app) waitPenalty(ctx context.Context) {
	if a.reentryDelay <= 0 {
		return
	}
	t := time.NewTimer(a.reentryDelay)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	case <-a.ending:
	}
}

func (a *app) connect(w http.ResponseWriter, r *http.Request) {
	type refusal struct {
		Detail string `json:"detail"`
		AT     string `json:"at,omitempty"`
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		answer(w, http.StatusUnsupportedMediaType, refusal{Detail: "the credentials come as JSON"})
		return
	}
	if r.Header.Get("X-Efaturad-App") != "1" {
		answer(w, http.StatusForbidden, refusal{Detail: "missing app header"})
		return
	}

	var in struct {
		User              string `json:"user"`
		Password          string `json:"password"`
		ATPublicKeyPEM    string `json:"atPublicKeyPEM,omitempty"`
		ATPublicKeyBase64 string `json:"atPublicKeyBase64,omitempty"`
		ClientCertPEM     string `json:"clientCertPEM,omitempty"`
		ClientKeyPEM      string `json:"clientKeyPEM,omitempty"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		answer(w, http.StatusBadRequest, refusal{Detail: "invalid JSON credentials payload"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		answer(w, http.StatusBadRequest, refusal{Detail: "invalid JSON credentials payload"})
		return
	}
	if in.User == "" || in.Password == "" || utf8.RuneCountInString(in.User) > 200 || utf8.RuneCountInString(in.Password) > 200 {
		answer(w, http.StatusBadRequest, refusal{Detail: "AT user and password are required (at most 200 characters each)"})
		return
	}

	select {
	case a.trying <- struct{}{}:
		defer func() { <-a.trying }()
	case <-r.Context().Done():
		return
	case <-a.ending:
		answer(w, http.StatusServiceUnavailable, refusal{Detail: "efaturad is ending"})
		return
	}

	// Re-entry path when efaturad is already connected: verify atomically under s.mu.Lock().
	// verifyReentry never returns a token if another tab disconnected in between (returns 409).
	if _, already := a.s.hasSession(); already {
		tok, status, detail := a.s.verifyReentry(in.User, in.Password)
		if status == http.StatusOK {
			answer(w, http.StatusOK, map[string]string{"token": tok})
			return
		}
		if status == http.StatusForbidden {
			a.waitPenalty(r.Context())
		}
		answer(w, status, refusal{Detail: detail})
		return
	}

	var pubBytes []byte
	switch {
	case strings.TrimSpace(in.ATPublicKeyBase64) != "":
		var err error
		pubBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(in.ATPublicKeyBase64))
		if err != nil {
			answer(w, http.StatusBadRequest, refusal{Detail: "invalid base64 AT public key"})
			return
		}
	case strings.TrimSpace(in.ATPublicKeyPEM) != "":
		pubBytes = []byte(in.ATPublicKeyPEM)
	default:
		answer(w, http.StatusBadRequest, refusal{Detail: "AT public key certificate (ChavePublicaAT.cer) is required"})
		return
	}
	pubKey, err := efatura.ParseATPublicKey(pubBytes)
	if err != nil {
		answer(w, http.StatusBadRequest, refusal{Detail: "invalid AT RSA public key or certificate"})
		return
	}

	var tlsCfg *tls.Config
	if strings.TrimSpace(in.ClientCertPEM) != "" || strings.TrimSpace(in.ClientKeyPEM) != "" {
		if strings.TrimSpace(in.ClientCertPEM) == "" || strings.TrimSpace(in.ClientKeyPEM) == "" {
			answer(w, http.StatusBadRequest, refusal{Detail: "both client certificate PEM and private key PEM are required for mutual TLS"})
			return
		}
		cliCert, err := efatura.LoadClientCertificate([]byte(in.ClientCertPEM), []byte(in.ClientKeyPEM))
		if err != nil {
			answer(w, http.StatusBadRequest, refusal{Detail: "invalid mutual-TLS client certificate or private key"})
			return
		}
		tlsCfg = efatura.ClientTLSConfig(cliCert, nil)
	}

	client, err := efatura.NewClient(efatura.Config{
		Environment:  a.env,
		SeriesURL:    a.seriesURL,
		FatcoreURL:   a.fatcoreURL,
		TransportURL: a.transportURL,
		Username:     in.User,
		Password:     in.Password,
		ATPublicKey:  pubKey,
		TLSConfig:    tlsCfg,
	})
	if err != nil {
		answer(w, http.StatusBadRequest, refusal{Detail: "invalid AT client configuration"})
		return
	}

	if !a.noProbe {
		probeCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if _, err := client.QuerySeries(probeCtx, efatura.QuerySeriesRequest{Series: "VERIFY"}); err != nil {
			var fault *efatura.SOAPFault
			if errors.As(err, &fault) {
				answer(w, http.StatusForbidden, refusal{Detail: "AT refused the credentials or WS-Security header", AT: fault.String})
				return
			}
			if errors.Is(err, context.DeadlineExceeded) {
				answer(w, http.StatusGatewayTimeout, refusal{Detail: "AT did not answer in time"})
				return
			}
			answer(w, http.StatusBadGateway, refusal{Detail: "could not verify credentials against AT SeriesWS"})
			return
		}
	}

	tok, status, detail := a.s.activateSession(client, in.User, in.Password)
	if status != http.StatusOK {
		if status == http.StatusForbidden {
			a.waitPenalty(r.Context())
		}
		answer(w, status, refusal{Detail: detail})
		return
	}
	answer(w, http.StatusOK, map[string]string{"token": tok})
}

func program() string {
	p, err := os.Executable()
	if err != nil {
		return "efaturad"
	}
	if q, err := filepath.EvalSymlinks(p); err == nil {
		p = q
	}
	return p
}

type note struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

var noteDir = os.UserConfigDir

func notePath() (string, error) {
	dir, err := noteDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "efaturad", "app.json"), nil
}

func writeNote(n note) error {
	p, err := notePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	_ = os.Remove(p)
	return os.WriteFile(p, b, 0o600)
}

func readNote() (note, error) {
	var n note
	p, err := notePath()
	if err != nil {
		return n, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return n, err
	}
	if json.Unmarshal(b, &n) == nil && n.Token != "" {
		if u, err := url.Parse(n.URL); err == nil &&
			u.Scheme == "http" &&
			u.User == nil &&
			u.RawQuery == "" &&
			u.Fragment == "" &&
			loopback(u.Hostname()) &&
			u.Path == "/mcp" {
			return n, nil
		}
	}
	return note{}, errors.New("efaturad app's note is not readable")
}

func removeNote(token string) {
	if n, err := readNote(); err != nil || n.Token != token {
		return
	}
	if p, err := notePath(); err == nil {
		_ = os.Remove(p)
	}
}

var noteHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func running(ctx context.Context, n note) (page string, ok bool) {
	page, _, ok = runningState(ctx, n)
	return page, ok
}

func runningState(ctx context.Context, n note) (page string, st openState, ok bool) {
	base := strings.TrimSuffix(n.URL, "/mcp")
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	number := secret()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/app/state?n="+number, nil)
	if err != nil {
		return "", openState{}, false
	}
	resp, err := noteHTTPClient.Do(req)
	if err != nil {
		return "", openState{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 8<<10)).Decode(&st) != nil ||
		!hmac.Equal([]byte(st.Proof), []byte(proof(n.Token, number))) {
		return "", openState{}, false
	}
	return base + "/", st, true
}

func proof(token, number string) string {
	m := hmac.New(sha256.New, []byte(token))
	_, _ = m.Write([]byte("efaturad app\n" + number))
	return hex.EncodeToString(m.Sum(nil))
}
