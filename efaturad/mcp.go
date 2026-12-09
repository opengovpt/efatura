package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// stdio serves, on stdin and stdout, the MCP tools of a running efaturad, for AI clients
// that spawn MCP servers as local programs. It reads EFATURAD_TOKEN from the environment
// and unsets it immediately.
func stdio(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	address := fs.String("url", "http://127.0.0.1:8080/mcp", "the running efaturad's MCP address")
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("mcp takes no positional arguments")
	}

	token := os.Getenv("EFATURAD_TOKEN")
	_ = os.Unsetenv("EFATURAD_TOKEN")
	if token == "" {
		return errors.New("set EFATURAD_TOKEN to efaturad's reader token")
	}
	if err := checkMCPURL(*address); err != nil {
		return fmt.Errorf("efaturad's address: %w", err)
	}
	if err := relay(ctx, *address, token, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func checkMCPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		if strings.EqualFold(h, "localhost") {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("plain HTTP is refused for non-loopback hosts")
	}
	return fmt.Errorf("unsupported scheme %q", u.Scheme)
}

func relay(ctx context.Context, endpoint, token string, t mcp.Transport) error {
	client := mcp.NewClient(&mcp.Implementation{Name: "efaturad-mcp", Version: version()}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Transport: bearerTransport{token: token},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil)
	if err != nil {
		return err
	}
	defer cs.Close()

	server := mcp.NewServer(&mcp.Implementation{Name: "efaturad", Version: version()},
		&mcp.ServerOptions{Instructions: cs.InitializeResult().Instructions})
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return err
		}
		server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return cs.CallTool(ctx, &mcp.CallToolParams{Name: req.Params.Name, Arguments: req.Params.Arguments})
		})
	}
	return server.Run(ctx, t)
}

type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}
