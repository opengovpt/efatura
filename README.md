# efatura

Go toolkit and local human-in-the-loop gateway for Portugal's **Autoridade Tributária e Aduaneira (AT)**
e-Fatura (`fatcorews`), Séries/ATCUD (`SeriesWS`), and Documentos de Transporte (`DocumentosTransporte`)
web services, plus **Portaria n.º 195/2020** fiscal QR codes and ATCUD formatting.

This is an independent open-source project of [opengov.pt](https://opengov.pt), not affiliated with or
endorsed by the Autoridade Tributária e Aduaneira (AT) or the Government of Portugal.

**Em português:** ver o [resumo](#resumo-em-português) no fim.

## On your own computer

`efaturad` runs directly on your computer with a local Portuguese browser page where you inspect the
exact validated SOAP XML before confirming any submission to AT — no Go installation needed. Download
the file for your computer from the [latest release](https://github.com/opengovpt/efatura/releases)
(once published) or build from source (`cd efaturad && go build .`):

| Computer | File |
| --- | --- |
| Windows (64-bit) | `efaturad-windows-amd64.exe` |
| Mac (Apple Silicon) | `efaturad-macos-arm64.tar.gz` |
| Mac (Intel) | `efaturad-macos-amd64.tar.gz` |
| Linux (64-bit) | `efaturad-linux-amd64.tar.gz` |

The binaries are not code-signed: Windows SmartScreen asks for confirmation ("More info" -> "Run anyway"),
and macOS Gatekeeper asks you to allow the app in System Settings -> Privacy & Security on the first run.
Verify downloads against `SHA256SUMS`.

Open `efaturad` (running `efaturad` with no arguments starts `efaturad app --env test` and opens your
browser; pass `--env prod` for AT production, `--at http://127.0.0.1:8081` against `efaturad fake`,
or `--no-probe` only if your AT sub-user lacks `WSE` SeriesWS read permission; scripts and containers
should pass an explicit subcommand such as `efaturad serve` or `efaturad openapi`):

- Listens **only on this computer** (`127.0.0.1:8080`, or a free local port if busy) and opens a local
  Portuguese page in your browser. The local page itself runs with strict CSP (`default-src 'none'`)
  and makes zero external requests (if you manually open `/docs`, that OpenAPI viewer loads Stoplight
  Elements from `unpkg.com`).
- Enter your AT sub-user (`WSE`/`WFA`/`WDT`), password, AT public key (`ChavePublicaAT.cer` / `.pem`),
  and (for real AT) your mutual-TLS client certificate and key. By default `efaturad app` verifies your
  credentials against AT SeriesWS before activating the session. Credentials live **in memory only**
  and are never written to disk or logged.
- `efaturad app` creates a random **reader** token written to `efaturad/app.json` inside your OS user
  configuration directory (`$XDG_CONFIG_HOME/efaturad/app.json` or `~/.config/efaturad/app.json` on Linux,
  `~/Library/Application Support/efaturad/app.json` on macOS, `%AppData%\efaturad\app.json` on Windows;
  mode `0600` on Unix) so `efaturad mcp` connects with zero tokens or flags (checking an HMAC
  proof-of-life before sending the token). A fresh **approver** token is minted on every connect and
  rotated on every disconnect; it lives **only in your browser page's memory**, is never written to
  disk, and is never accepted by `/mcp`.
- When an AI (Claude Desktop, Claude Code, Codex) or local program prepares a series registration,
  invoice, work document, receipt, or transport guide via the reader token or MCP, it appears under
  **«À espera de confirmação»** with the exact SOAP Body XML and SHA-256. No MCP tool can confirm or
  cancel submissions — confirmation requires the approver token on the page.
- **Security boundary:** `efaturad app` is designed for a single-user personal computer. It stops remote
  websites (Host/Origin/Fetch-metadata/CSP/CORP guards) and stops MCP/AI tool calls from sending
  unconfirmed writes to AT, and throttles/locks out re-entry password guesses. Like any desktop program,
  it cannot defend against another process running as the same OS user with arbitrary code execution
  (which could inspect process memory or talk to AT directly). If building from source, copy AI setup
  snippets from a built binary (`go build .`) rather than `go run . app`.
- Close the window or click **«Terminar o efaturad»** to erase credentials from memory and remove `app.json`.

### Try locally without AT credentials (`efaturad fake` + `efaturad app`)

```sh
# Terminal 1: start the local pretend AT SOAP server (real WS-Security RSA+AES verification)
cd efaturad
go run . fake --addr 127.0.0.1:8081 --cert-out ./fake-at.cer

# Terminal 2: open the local browser app pointing at the pretend AT server
# Sign in on the page with user 599999993/1, password demo, and ./fake-at.cer
cd efaturad
go run . app --at http://127.0.0.1:8081
```

## The Go library (`github.com/opengovpt/efatura`)

Dependency-free (`go 1.22`, standard library only):

- **SeriesWS** (`Comunicacao_Series.wsdl`, `http://at.gov.pt/`): `RegisterSeries`, `FinalizeSeries`,
  `CancelSeries`, `QuerySeries` (ATCUD series communication, including `MG`/`GC` transport guides).
- **fatcorews** (`Fatcorews.wsdl`, `http://factemi.at.min_financas.pt/documents`): all 9 SOAP operations
  (`RegisterInvoice`, `ChangeInvoiceStatus`, `DeleteInvoice`, `RegisterWork`, `ChangeWorkStatus`,
  `DeleteWork`, `RegisterPayment`, `ChangePaymentStatus`, `DeletePayment`).
- **DocumentosTransporte** (`documentosTransporte.wsdl`,
  `https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/`): `SendTransportDoc` (`GR`,
  `GT`, `GA`, `GC`, `GD`) to obtain AT's `ATDocCodeID` (ports 701 / 401).
- **Portaria n.º 195/2020**: `FormatATCUD`, `ValidATCUD`, ATCUD/document sequence cross-checks, and AT
  QR Spec v1.1 `QRCode` validation, canonical `Encode`, and strict `ParseQRCode` (canonical order,
  `YYYYMMDD`, 2-decimal monetary amounts, unsigned `0..9999` `R`, transport docs `D:GC`/`E:T`).
- **AT WS-Security & mTLS**: per-request AES-128-ECB-PKCS7 + RSA-PKCS1v15 `UsernameToken` encryption
  (>= 1024-bit RSA floor), multi-PEM/DER `ChavePublicaAT.cer` parsing, TLS 1.2+ floor, redirect refusal,
  optional UTF-8 BOM handling, and fail-closed SOAP response decoding.
- **Official AT code tables & validators**: `ValidNIF` (prefix + mod-11), VAT exemption M-codes
  (`M01`–`M99`), SAF-T PT versions, document classes/types, control-character rejection, and structured
  `Problems` validation before any XML or network call.

```go
pubKey, err := efatura.ParseATPublicKey(atCertBytes) // ChavePublicaAT.cer (PEM or DER)
if err != nil {
	log.Fatal(err)
}
clientCert, err := efatura.LoadClientCertificate(certPEM, keyPEM)
if err != nil {
	log.Fatal(err)
}

client, err := efatura.NewClient(efatura.Config{
	Environment: efatura.EnvTest, // ports 722, 723 & 701; switch to EnvProd for 422, 423 & 401
	Username:    "599999993/1",
	Password:    password,
	ATPublicKey: pubKey,
	TLSConfig:   efatura.ClientTLSConfig(clientCert, nil),
})
if err != nil {
	log.Fatal(err)
}

resp, err := client.RegisterSeries(ctx, efatura.RegisterSeriesRequest{
	Series:             "A2026",
	SeriesType:         "N",
	DocClass:           "SI",
	DocType:            "FT",
	InitialSeq:         "1",
	ExpectedStartDate:  "2026-01-01",
	SoftwareCertNumber: 1234,
	ProcessingMethod:   "PI",
})
```

### Portaria n.º 195/2020 ATCUD & QR code

```go
atcud, err := efatura.FormatATCUD("JJJ12345", 1) // "JJJ12345-1"

qr := efatura.QRCode{
	IssuerNIF:       "599999993",
	CustomerNIF:     efatura.ConsumidorFinal,
	CustomerCountry: "PT",
	DocType:         "FT",
	DocStatus:       "N",
	DocDate:         "2026-03-15",
	DocID:           "FT A2026/1",
	ATCUD:           atcud,
	TaxSpaces:       []efatura.QRTaxSpace{{Region: "PT", NormalBase: "100.00", NormalTax: "23.00"}},
	TotalTax:        "23.00",
	GrossTotal:      "123.00",
	Hash:            "AbCd",
	CertNumber:      1234,
}
payload, err := qr.Encode()
```

## Server, OpenAPI and MCP (`efaturad serve`)

`efaturad` (`github.com/opengovpt/efatura/efaturad`) also runs headlessly for servers or Postman/GPT
Actions (1 MiB body cap across HTTP and stateless `/mcp`). Every mutating AT call produces a validated
XML preview (with SHA-256) that only a human holding `EFATURAD_APPROVER_TOKEN` can confirm
(`POST /v1/submissions/{id}/confirm`) or clear (`DELETE /v1/submissions/{id}`, `DELETE /v1/submissions`,
`DELETE /v1/submissions?completed=true`, `DELETE /v1/submissions?all=true`). Confirmation verifies the
SHA-256 and transmits the exact previewed XML bytes without re-marshaling.

Note: until library `v0.1.0` is tagged, `efaturad/go.mod` uses a local `replace` against `..`, so run it
from a clone of this repository. The interactive `/docs` viewer loads Stoplight Elements from `unpkg.com`.

```sh
cd efaturad

# Headless server against efaturad fake (or pass --env test / --env prod with real AT credentials)
export EFATURAD_TOKEN=$(openssl rand -hex 24)
export EFATURAD_APPROVER_TOKEN=$(openssl rand -hex 24)
export AT_USER=599999993/1
export AT_PASSWORD=demo
export AT_PUBLIC_KEY_FILE=./fake-at.cer
go run . serve --addr 127.0.0.1:8080 --at http://127.0.0.1:8081

# Offline-only tools (code lists, NIF, ATCUD, QR encode/parse, and XML previews)
go run . serve --offline --addr 127.0.0.1:8080

# Print OpenAPI 3.1 (or --3.0 for Postman / GPT Actions, with optional --server URL)
go run . openapi --3.0 --server https://efatura.example.com

# Relay MCP over stdio (finds running efaturad app automatically, or set EFATURAD_TOKEN + --url)
go run . mcp
```

If a confirmed submission enters `failed` after a network timeout, query AT (`POST /v1/series/query` or
Portal das Finanças) to check whether AT processed the request before preparing a new submission.

## Schema verification against official AT WSDLs

Every SOAP body generated by `efatura` is validated against every matching `<schema>` element extracted
from AT's official `Comunicacao_Series*.wsdl`, `Fatcorews*.wsdl`, and `DocumentosTransporte*.wsdl` files
using `xmllint`:

```sh
EFATURA_WSDL=/path/to/at-wsdls go test -v -run TestTheSchemas ./...
```

## Resumo em português

Biblioteca de código aberto, em Go, e aplicação local (`efaturad`) para os webservices da **Autoridade
Tributária e Aduaneira (AT)**: comunicação de séries/ATCUD (`SeriesWS`), faturação (`fatcorews`),
documentos de transporte (`DocumentosTransporte`) e códigos QR / ATCUD da **Portaria n.º 195/2020**.

- **No seu computador (`efaturad`).** Abra `efaturad` (ou `efaturad app`) para abrir uma página local no
  navegador onde introduz as credenciais da AT (guardadas só na memória, nunca em disco), liga assistentes
  de IA (Claude Desktop, Claude Code, Codex) via MCP sem configurar tokens e confirma manualmente cada
  comunicação depois de ler o XML SOAP exato. Nenhuma ferramenta MCP pode confirmar ou enviar dados à AT.
- **Experimentar sem credenciais da AT (`efaturad fake`).** Inclui um servidor SOAP simulado com
  verificação real de WS-Security (RSA + AES) para testar todo o fluxo localmente.
- **Biblioteca Go (`github.com/opengovpt/efatura`).** Sem dependências externas: validação completa antes
  de qualquer chamada de rede, WS-Security da AT, TLS mútuo, `FormatATCUD`, `QRCode.Encode` / `ParseQRCode`
  e todas as operações de `SeriesWS`, `fatcorews` e `DocumentosTransporte`.

Projeto independente da organização [opengov.pt](https://opengov.pt), sem ligação à Autoridade Tributária
e Aduaneira (AT) nem ao Governo de Portugal.

## License

Apache License 2.0. See [LICENSE](LICENSE).
