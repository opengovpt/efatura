// Command efaturad exposes Portugal's AT e-Fatura (fatcorews), Séries/ATCUD (SeriesWS),
// DocumentosTransporte and Portaria n.º 195/2020 QR/ATCUD tools as a local browser app,
// an HTTP API (OpenAPI 3.1/3.0) and an MCP server.
//
//	efaturad app      on your own computer: serve the API and open efaturad's page in your browser,
//	                  where you enter AT credentials, inspect each prepared SOAP XML and confirm it;
//	                  running efaturad with no arguments does the same
//	efaturad serve    serve the HTTP API and MCP endpoint (/mcp)
//	efaturad openapi  print the OpenAPI document (3.1, or 3.0.3 with --3.0)
//	efaturad mcp      relay a running efaturad's MCP tools over stdin/stdout (finds efaturad app automatically)
//	efaturad fake     serve a pretend AT SOAP server locally to try efaturad without AT credentials
//	efaturad version  print efaturad's version
//
// Offline tools (code tables, NIF checks, ATCUD formatting, QR code encode/parse) and SeriesWS
// queries answer immediately. Every mutating AT call produces a validated XML preview that only a
// human holding the approver token (or confirming on efaturad's page) can send; no MCP tool can confirm.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/efatura"
	"github.com/opengovpt/efatura/efaturad/internal/fake"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// With no command (e.g. double-clicking the downloaded binary), efaturad runs as efaturad app.
	cmd, args := "app", []string(nil)
	if len(os.Args) > 1 {
		cmd, args = os.Args[1], os.Args[2:]
	}
	ctx, stop := untilAskedToEnd(context.Background())
	defer stop()

	var err error
	switch cmd {
	case "app":
		err = runApp(ctx, log, args, os.Stderr)
	case "serve":
		err = serve(ctx, log, args)
	case "openapi":
		err = openapi(args)
	case "mcp":
		err = stdio(ctx, args)
	case "fake":
		err = runFake(ctx, log, args)
	case "version", "--version":
		fmt.Printf("efaturad %s\n", version())
	default:
		err = fmt.Errorf("unknown command %q: efaturad app | serve | openapi | mcp | fake | version", cmd)
	}
	if err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func untilAskedToEnd(ctx context.Context) (context.Context, context.CancelFunc) {
	asks := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		asks = append(asks, syscall.SIGHUP)
	}
	return signal.NotifyContext(ctx, asks...)
}

func validateBearerToken(name, token string) error {
	if len(token) < 24 {
		return fmt.Errorf("set %s to at least 24 characters (openssl rand -hex 24)", name)
	}
	if strings.TrimSpace(token) != token {
		return fmt.Errorf("%s must not start or end with whitespace", name)
	}
	distinct := map[rune]struct{}{}
	for _, r := range token {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s must not contain control characters", name)
		}
		distinct[r] = struct{}{}
	}
	if len(distinct) < 8 || isPeriodicToken(token) {
		return fmt.Errorf("%s is too weak (use openssl rand -hex 24)", name)
	}
	return nil
}

func isPeriodicToken(s string) bool {
	for p := 1; p <= len(s)/2 && p <= 8; p++ {
		if len(s)%p != 0 {
			continue
		}
		if strings.Repeat(s[:p], len(s)/p) == s {
			return true
		}
	}
	return false
}

func readTokens() (reader, approver string, err error) {
	reader, approver = os.Getenv("EFATURAD_TOKEN"), os.Getenv("EFATURAD_APPROVER_TOKEN")
	_ = os.Unsetenv("EFATURAD_TOKEN")
	_ = os.Unsetenv("EFATURAD_APPROVER_TOKEN")
	if err := validateBearerToken("EFATURAD_TOKEN", reader); err != nil {
		return "", "", err
	}
	if err := validateBearerToken("EFATURAD_APPROVER_TOKEN", approver); err != nil {
		return "", "", err
	}
	if reader == approver {
		return "", "", errors.New("EFATURAD_TOKEN and EFATURAD_APPROVER_TOKEN must differ")
	}
	return reader, approver, nil
}

func resolveATEndpoints(atBase, seriesURL, fatcoreURL, transportURL string) (string, string, string) {
	if atBase != "" {
		base := strings.TrimRight(atBase, "/")
		if seriesURL == "" {
			seriesURL = base + "/SeriesWSService"
		}
		if fatcoreURL == "" {
			fatcoreURL = base + "/fatcorews/ws/"
		}
		if transportURL == "" {
			transportURL = base + "/sgdtws/documentosTransporte/"
		}
	}
	return seriesURL, fatcoreURL, transportURL
}

func serve(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on; place TLS in front for remote callers")
	envName := fs.String("env", string(efatura.EnvTest), "AT environment: test (default) or prod")
	offline := fs.Bool("offline", false, "run without AT credentials (offline tools, code lists, and XML previews only)")
	atBase := fs.String("at", "", "base URL for all three AT endpoints (shortcut for efaturad fake, e.g. http://127.0.0.1:8081)")
	seriesURL := fs.String("series-url", "", "override AT SeriesWS endpoint URL (e.g. efaturad fake)")
	fatcoreURL := fs.String("fatcore-url", "", "override AT fatcorews endpoint URL (e.g. efaturad fake)")
	transportURL := fs.String("transport-url", "", "override AT DocumentosTransporte endpoint URL (e.g. efaturad fake)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("serve takes no positional arguments")
	}

	reader, approver, err := readTokens()
	if err != nil {
		return err
	}
	if host, _, err := net.SplitHostPort(*addr); err != nil || !loopback(host) {
		log.Warn("binding non-loopback address over plain HTTP; place TLS in front for remote callers", "addr", *addr)
	}

	sURL, fURL, tURL := resolveATEndpoints(*atBase, *seriesURL, *fatcoreURL, *transportURL)
	env := efatura.Environment(*envName)
	var client *efatura.Client
	if !*offline {
		user, pass := os.Getenv("AT_USER"), os.Getenv("AT_PASSWORD")
		pubPath := os.Getenv("AT_PUBLIC_KEY_FILE")
		certPath := os.Getenv("AT_CLIENT_CERT_FILE")
		keyPath := os.Getenv("AT_CLIENT_KEY_FILE")
		for _, k := range []string{"AT_USER", "AT_PASSWORD", "AT_PUBLIC_KEY_FILE", "AT_CLIENT_CERT_FILE", "AT_CLIENT_KEY_FILE"} {
			_ = os.Unsetenv(k)
		}
		if user == "" || pass == "" || pubPath == "" {
			return errors.New("set AT_USER, AT_PASSWORD and AT_PUBLIC_KEY_FILE (or pass --offline)")
		}
		pubBytes, err := os.ReadFile(pubPath)
		if err != nil {
			return fmt.Errorf("read AT_PUBLIC_KEY_FILE: %w", err)
		}
		pubKey, err := efatura.ParseATPublicKey(pubBytes)
		if err != nil {
			return err
		}
		var tlsCfg *tls.Config
		if certPath != "" || keyPath != "" {
			if certPath == "" || keyPath == "" {
				return errors.New("set both AT_CLIENT_CERT_FILE and AT_CLIENT_KEY_FILE for mutual TLS")
			}
			cPEM, err := os.ReadFile(certPath)
			if err != nil {
				return fmt.Errorf("read AT_CLIENT_CERT_FILE: %w", err)
			}
			kPEM, err := os.ReadFile(keyPath)
			if err != nil {
				return fmt.Errorf("read AT_CLIENT_KEY_FILE: %w", err)
			}
			cliCert, err := efatura.LoadClientCertificate(cPEM, kPEM)
			if err != nil {
				return fmt.Errorf("load AT client certificate: %w", err)
			}
			tlsCfg = efatura.ClientTLSConfig(cliCert, nil)
		}
		client, err = efatura.NewClient(efatura.Config{
			Environment:  env,
			SeriesURL:    sURL,
			FatcoreURL:   fURL,
			TransportURL: tURL,
			Username:     user,
			Password:     pass,
			ATPublicKey:  pubKey,
			TLSConfig:    tlsCfg,
		})
		if err != nil {
			return err
		}
	}

	_, h := newService(client, env, reader, approver, log)
	return listen(ctx, log, *addr, h)
}

func listen(ctx context.Context, log *slog.Logger, addr string, h http.Handler) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return serveOn(ctx, log, ln, h)
}

func serveOn(ctx context.Context, log *slog.Logger, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      submitTimeout + 15*time.Second,
		IdleTimeout:       120 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), submitTimeout+5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shut); err != nil {
			log.Error("shutdown finished with active requests", "err", err.Error())
		}
	}()
	log.Info("listening", "addr", ln.Addr().String())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func openapi(args []string) error {
	fs := flag.NewFlagSet("openapi", flag.ExitOnError)
	v30 := fs.Bool("3.0", false, "write OpenAPI 3.0.3 instead of 3.1")
	server := fs.String("server", "", "efaturad's public URL for the OpenAPI servers block")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("openapi takes no positional arguments")
	}

	s, _ := newService(nil, efatura.EnvTest, "reader", "approver", slog.New(slog.DiscardHandler))
	if *server != "" {
		s.api.OpenAPI().Servers = []*huma.Server{{URL: *server}}
	}
	var b []byte
	var err error
	if *v30 {
		b, err = s.api.OpenAPI().Downgrade()
	} else {
		b, err = json.Marshal(s.api.OpenAPI())
	}
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return err
	}
	out.WriteByte('\n')
	_, err = os.Stdout.Write(out.Bytes())
	return err
}

func runFake(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("fake", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8081", "address to listen on")
	user := fs.String("user", "599999993/1", "expected AT sub-user")
	pass := fs.String("password", "demo", "expected AT password")
	certOut := fs.String("cert-out", "", "where to write the fake AT RSA public key certificate (default: unique temp file)")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("fake takes no positional arguments")
	}

	f, err := fake.New(*user, *pass)
	if err != nil {
		return err
	}
	certPath := *certOut
	if certPath == "" {
		tf, err := os.CreateTemp("", "efaturad-fake-at-*.cer")
		if err != nil {
			return fmt.Errorf("create temp fake AT cert: %w", err)
		}
		certPath = tf.Name()
		if _, err := tf.Write(f.CertPEM); err != nil {
			_ = tf.Close()
			return fmt.Errorf("write fake AT cert: %w", err)
		}
		if err := tf.Close(); err != nil {
			return fmt.Errorf("close fake AT cert: %w", err)
		}
		defer os.Remove(certPath)
	} else {
		if err := os.WriteFile(certPath, f.CertPEM, 0o600); err != nil {
			return fmt.Errorf("write fake AT cert: %w", err)
		}
	}
	log.Info("fake AT SOAP server ready",
		"url", "http://"+*addr,
		"user", *user,
		"cert", certPath)
	return listen(ctx, log, *addr, f)
}
