package efatura

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// parseRequiredSingleXMLInt strictly parses an integer decoded into a []string slice,
// requiring exactly one element and rejecting missing, duplicate, empty (<Tag/>),
// whitespace-only, or non-integer values.
func parseRequiredSingleXMLInt(vals []string, elem string) (int, error) {
	if len(vals) == 0 {
		return 0, fmt.Errorf("efatura: AT SOAP response missing <%s>", elem)
	}
	if len(vals) > 1 {
		return 0, fmt.Errorf("efatura: AT SOAP response has duplicate <%s>", elem)
	}
	s := strings.TrimSpace(vals[0])
	if s == "" {
		return 0, fmt.Errorf("efatura: AT SOAP response has empty <%s>", elem)
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("efatura: AT SOAP response has invalid <%s>: %w", elem, err)
	}
	return n, nil
}

// maxResponseBytes caps SOAP responses read from AT to 4 MiB.
const maxResponseBytes = 4 << 20

// Config configures a Client for AT SeriesWS and fatcorews SOAP calls.
type Config struct {
	// Environment selects AT's test (default) or production endpoints when custom URLs are not set.
	Environment Environment
	// SeriesURL overrides the SeriesWS endpoint (optional; useful for local tests or proxies).
	SeriesURL string
	// FatcoreURL overrides the fatcorews endpoint (optional; useful for local tests or proxies).
	FatcoreURL string
	// TransportURL overrides the DocumentosTransporte endpoint (optional; useful for local tests or proxies).
	TransportURL string
	// Username is the AT Portal das Finanças sub-user identifier (e.g. "599999993/1").
	Username string
	// Password is the AT sub-user password. Never logged or included in errors.
	Password string
	// ATPublicKey is AT's RSA public key (e.g. parsed from ChavePublicaAT.cer via ParseATPublicKey).
	ATPublicKey *rsa.PublicKey
	// TLSConfig configures mutual TLS with AT. Ignored if HTTPClient is provided.
	TLSConfig *tls.Config
	// HTTPClient optionally supplies a custom HTTP client (e.g. with custom transport or timeout).
	HTTPClient *http.Client
	// Clock optionally supplies the current UTC time for WS-Security Created timestamps (tests).
	Clock func() time.Time
	// AllowInsecureHTTP permits non-loopback http:// custom URLs (for private relays/tests only).
	AllowInsecureHTTP bool
}

// Client calls AT's SeriesWS and fatcorews SOAP 1.1 web services.
// A Client is safe for concurrent use by multiple goroutines.
type Client struct {
	seriesURL    string
	fatcoreURL   string
	transportURL string
	username     string
	password     string
	atPubKey     *rsa.PublicKey
	http         *http.Client
	clock        func() time.Time
}

// NewClient constructs a validated AT SOAP client.
func NewClient(cfg Config) (*Client, error) {
	env := cfg.Environment
	if env == "" {
		env = EnvTest
	}
	var seriesURL, fatcoreURL, transportURL string
	switch env {
	case EnvTest:
		seriesURL, fatcoreURL, transportURL = SeriesTestURL, FatcoreTestURL, TransportTestURL
	case EnvProd:
		seriesURL, fatcoreURL, transportURL = SeriesProdURL, FatcoreProdURL, TransportProdURL
	default:
		return nil, fmt.Errorf("efatura: unknown environment %q (use EnvTest or EnvProd)", env)
	}
	if cfg.SeriesURL != "" {
		seriesURL = cfg.SeriesURL
	}
	if cfg.FatcoreURL != "" {
		fatcoreURL = cfg.FatcoreURL
	}
	if cfg.TransportURL != "" {
		transportURL = cfg.TransportURL
	}
	if err := checkEndpointURL(seriesURL, cfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("efatura: invalid SeriesURL: %w", err)
	}
	if err := checkEndpointURL(fatcoreURL, cfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("efatura: invalid FatcoreURL: %w", err)
	}
	if err := checkEndpointURL(transportURL, cfg.AllowInsecureHTTP); err != nil {
		return nil, fmt.Errorf("efatura: invalid TransportURL: %w", err)
	}
	if cfg.Username == "" {
		return nil, errors.New("efatura: Username is required")
	}
	if cfg.Password == "" {
		return nil, errors.New("efatura: Password is required")
	}
	if cfg.ATPublicKey == nil || cfg.ATPublicKey.N == nil {
		return nil, errors.New("efatura: ATPublicKey is required")
	}
	if cfg.ATPublicKey.N.BitLen() < minATRSABits {
		return nil, fmt.Errorf("efatura: ATPublicKey must be at least %d bits", minATRSABits)
	}

	refuseRedirects := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var hc *http.Client
	if cfg.HTTPClient == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if cfg.TLSConfig != nil {
			tc := cfg.TLSConfig.Clone()
			if tc.MinVersion < tls.VersionTLS12 {
				tc.MinVersion = tls.VersionTLS12
			}
			tr.TLSClientConfig = tc
		} else {
			tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		hc = &http.Client{
			Transport:     tr,
			Timeout:       30 * time.Second,
			CheckRedirect: refuseRedirects,
		}
	} else {
		cp := *cfg.HTTPClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = refuseRedirects
		}
		hc = &cp
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	return &Client{
		seriesURL:    seriesURL,
		fatcoreURL:   fatcoreURL,
		transportURL: transportURL,
		username:     cfg.Username,
		password:     cfg.Password,
		atPubKey:     cfg.ATPublicKey,
		http:         hc,
		clock:        clk,
	}, nil
}

// checkEndpointURL requires https:// unless the host is loopback or allowHTTP is true.
func checkEndpointURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New("plain HTTP is refused for non-loopback hosts (credentials require TLS)")
	default:
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SOAPFault represents a SOAP 1.1 <Fault> returned by AT.
type SOAPFault struct {
	StatusCode int    `json:"statusCode"`
	Code       string `xml:"faultcode" json:"code"`
	String     string `xml:"faultstring" json:"string"`
	Actor      string `xml:"faultactor,omitempty" json:"actor,omitempty"`
	Detail     string `xml:"detail,omitempty" json:"detail,omitempty"`
}

func (f *SOAPFault) Error() string {
	if f.Code != "" && f.String != "" {
		return fmt.Sprintf("AT SOAP fault %s: %s", f.Code, f.String)
	}
	if f.String != "" {
		return fmt.Sprintf("AT SOAP fault: %s", f.String)
	}
	return fmt.Sprintf("AT SOAP fault (HTTP %d)", f.StatusCode)
}

type soapEnvelopeOut struct {
	XMLName xml.Name       `xml:"S:Envelope"`
	XmlnsS  string         `xml:"xmlns:S,attr"`
	Header  soapHeaderOut  `xml:"S:Header"`
	Body    soapRawBodyOut `xml:"S:Body"`
}

type soapHeaderOut struct {
	Security wsseHeaderXML `xml:"wss:Security"`
}

type soapRawBodyOut struct {
	Inner []byte `xml:",innerxml"`
}

// parseSOAPEnvelopeStrictly parses a SOAP 1.1 Envelope, requiring a root <Envelope> element in
// SOAPEnvelopeNS, exactly one <Body> child, and no trailing non-whitespace tokens after </Envelope>.
func parseSOAPEnvelopeStrictly(raw []byte) ([]byte, error) {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.ProcInst, xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			return nil, errors.New("unexpected character data before SOAP Envelope")
		case xml.StartElement:
			root = t
		default:
			return nil, errors.New("unexpected token before SOAP Envelope")
		}
		break
	}
	if root.Name.Local != "Envelope" || root.Name.Space != SOAPEnvelopeNS {
		return nil, fmt.Errorf("unexpected root element {%s}%s (expected SOAP 1.1 Envelope)", root.Name.Space, root.Name.Local)
	}

	var bodyRaw []byte
	bodyCount := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			goto afterRoot
		case xml.StartElement:
			if t.Name.Local == "Body" && t.Name.Space == SOAPEnvelopeNS {
				bodyCount++
				if bodyCount > 1 {
					return nil, errors.New("duplicate SOAP Body element")
				}
				var b soapBodyIn
				if err := dec.DecodeElement(&b, &t); err != nil {
					return nil, err
				}
				bodyRaw = b.Raw
			} else {
				if err := dec.Skip(); err != nil {
					return nil, err
				}
			}
		}
	}

afterRoot:
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			return nil, errors.New("trailing data after SOAP Envelope")
		default:
			return nil, errors.New("trailing content after SOAP Envelope")
		}
	}
	if bodyCount != 1 {
		return nil, errors.New("SOAP Envelope missing Body")
	}
	return bodyRaw, nil
}

type soapBodyIn struct {
	Raw []byte `xml:",innerxml"`
}

// BuildSOAPEnvelope wraps a marshaled SOAP body element in a SOAP 1.1 envelope
// with a freshly encrypted AT WS-Security UsernameToken header.
func BuildSOAPEnvelope(bodyXML []byte, tok UsernameToken) ([]byte, error) {
	env := soapEnvelopeOut{
		XmlnsS: SOAPEnvelopeNS,
		Header: soapHeaderOut{Security: tok.headerXML()},
		Body:   soapRawBodyOut{Inner: bodyXML},
	}
	b, err := xml.Marshal(env)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

type xmlSOAPFaultDetail struct {
	Raw string `xml:",innerxml"`
}

type xmlSOAPFault struct {
	Code   string              `xml:"faultcode"`
	String string              `xml:"faultstring"`
	Actor  string              `xml:"faultactor"`
	Detail *xmlSOAPFaultDetail `xml:"detail"`
}

func (c *Client) call(ctx context.Context, endpoint, soapAction, wantRespElem string, bodyXML []byte, dst any) error {
	tok, err := BuildUsernameToken(c.username, c.password, c.atPubKey, c.clock())
	if err != nil {
		return err
	}
	envelope, err := BuildSOAPEnvelope(bodyXML, tok)
	if err != nil {
		return fmt.Errorf("efatura: marshal SOAP envelope: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(envelope))
	if err != nil {
		return fmt.Errorf("efatura: build HTTP request: %w", err)
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"`+soapAction+`"`)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("efatura: SOAP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("efatura: refused HTTP %d redirect from AT endpoint", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("efatura: read SOAP response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("efatura: SOAP response exceeded %d bytes", maxResponseBytes)
	}

	// Strictly parse SOAP 1.1 Envelope (even on HTTP 500, where SOAP 1.1 puts Faults).
	bodyRaw, err := parseSOAPEnvelopeStrictly(raw)
	if err != nil {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("efatura: HTTP %d from AT (non-SOAP response)", resp.StatusCode)
		}
		return fmt.Errorf("efatura: decode SOAP envelope: %w", err)
	}

	// Find the first element inside <Body> and reject multiple sibling payload elements.
	dec := xml.NewDecoder(bytes.NewReader(bodyRaw))
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return fmt.Errorf("efatura: empty SOAP Body (HTTP %d)", resp.StatusCode)
		}
		if err != nil {
			return fmt.Errorf("efatura: parse SOAP Body: %w", err)
		}
		se, ok := t.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "Fault" {
			var wire xmlSOAPFault
			if err := dec.DecodeElement(&wire, &se); err != nil {
				return fmt.Errorf("efatura: decode SOAP Fault (HTTP %d): %w", resp.StatusCode, err)
			}
			fault := SOAPFault{
				StatusCode: resp.StatusCode,
				Code:       wire.Code,
				String:     wire.String,
				Actor:      wire.Actor,
			}
			if wire.Detail != nil {
				fault.Detail = strings.TrimSpace(wire.Detail.Raw)
			}
			return &fault
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("efatura: unexpected HTTP %d with SOAP element %s", resp.StatusCode, se.Name.Local)
		}
		if wantRespElem != "" && se.Name.Local != wantRespElem {
			return fmt.Errorf("efatura: unexpected SOAP response element %q (expected %q)", se.Name.Local, wantRespElem)
		}
		if err := dec.DecodeElement(dst, &se); err != nil {
			return fmt.Errorf("efatura: decode SOAP response %s: %w", se.Name.Local, err)
		}
		// Reject trailing sibling elements inside <Body>.
		for {
			t2, err := dec.Token()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return fmt.Errorf("efatura: parse trailing SOAP Body: %w", err)
			}
			switch x := t2.(type) {
			case xml.Comment:
				continue
			case xml.CharData:
				if len(bytes.TrimSpace(x)) == 0 {
					continue
				}
				return errors.New("efatura: unexpected trailing data inside SOAP Body")
			default:
				return errors.New("efatura: unexpected multiple elements inside SOAP Body")
			}
		}
	}
}
