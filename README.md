# efatura

Go toolkit for Portugal's Autoridade Tributária e Aduaneira (AT) invoicing and series web services:

- **Core Go library (`github.com/opengovpt/efatura`)** — dependency-free (`go 1.22`, stdlib only):
  - **SeriesWS** (`Comunicacao_Series.wsdl`, `http://at.gov.pt/`): `RegisterSeries`, `FinalizeSeries`, `CancelSeries`, `QuerySeries` (ATCUD series communication, including `MG`/`GC` transport guides).
  - **fatcorews** (`Fatcorews.wsdl`, `http://factemi.at.min_financas.pt/documents`): all 9 SOAP operations (`RegisterInvoice`, `ChangeInvoiceStatus`, `DeleteInvoice`, `RegisterWork`, `ChangeWorkStatus`, `DeleteWork`, `RegisterPayment`, `ChangePaymentStatus`, `DeletePayment`).
  - **DocumentosTransporte** (`documentosTransporte.wsdl`, `https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/`): `SendTransportDoc` (`GR`, `GT`, `GA`, `GC`, `GD`) to obtain AT's `ATDocCodeID` (ports 701 / 401).
  - **Portaria n.º 195/2020**: `FormatATCUD`, `ValidATCUD`, ATCUD/document sequence cross-checks, and AT QR Spec v1.1 `QRCode` validation, canonical `Encode`, and strict `ParseQRCode` (canonical order, `YYYYMMDD`, 2-decimal monetary amounts, unsigned `0..9999` `R`, transport docs `D:GC`/`E:T`).
  - **AT WS-Security & mTLS**: per-request AES-128-ECB-PKCS7 + RSA-PKCS1v15 `UsernameToken` encryption (>= 1024-bit RSA floor), multi-PEM/DER `ChavePublicaAT.cer` parsing, TLS 1.2+ floor, redirect refusal, and fail-closed SOAP response decoding.
  - **Official AT code tables & validators**: `ValidNIF` (prefix + mod-11), VAT exemption M-codes (`M01`–`M99`), SAF-T PT versions, document classes/types, control-character rejection, and structured `Problems` validation before any XML or network call.
- **`efaturad` (`github.com/opengovpt/efatura/efaturad`)** — HTTP API (OpenAPI 3.1 / 3.0.3) and MCP server (1 MiB body cap across both HTTP and `/mcp`):
  - Offline tools (code tables, NIF check, ATCUD, QR encode/parse) and `SeriesWS` queries answer immediately.
  - Every mutating AT call produces an in-memory validated XML preview (with SHA-256) that **only a human with the approver token** can confirm (`POST /v1/submissions/{id}/confirm`) or cancel (`DELETE /v1/submissions/{id}`, `DELETE /v1/submissions`). Confirmation verifies the SHA-256 and transmits the exact previewed XML bytes without re-marshaling. No MCP tool can confirm or cancel submissions.
  - If a confirmed submission enters `failed` after a network timeout, query AT (`POST /v1/series/query` or Portal das Finanças) to check whether AT processed the request before preparing a new submission.

> **Projeto comunitário / Community project:** Ferramentas de código aberto da organização [opengov.pt](https://opengov.pt), sem ligação à Autoridade Tributária e Aduaneira (AT) nem ao Governo de Portugal.

## Library quickstart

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

## Running `efaturad`

### Try locally without AT credentials (`fake` + `serve`)

```sh
# Terminal 1: start a local pretend AT SOAP server (real WS-Security RSA+AES + timestamp verification)
# Logs the generated temporary certificate path (or pass --cert-out ./fake-at.cer)
cd efaturad
go run . fake --addr 127.0.0.1:8081 --cert-out ./fake-at.cer

# Terminal 2: start efaturad against it
cd efaturad
export EFATURAD_TOKEN=$(openssl rand -hex 24)
export EFATURAD_APPROVER_TOKEN=$(openssl rand -hex 24)
export AT_USER=599999993/1
export AT_PASSWORD=demo
export AT_PUBLIC_KEY_FILE=./fake-at.cer

go run . serve \
  --addr 127.0.0.1:8080 \
  --series-url http://127.0.0.1:8081/SeriesWSService \
  --fatcore-url http://127.0.0.1:8081/fatcorews/ws/ \
  --transport-url http://127.0.0.1:8081/sgdtws/documentosTransporte/
```

For offline-only tools (code lists, NIF validation, ATCUD, QR code encode/parse, and XML previews), pass `--offline` with no `AT_*` variables.

### OpenAPI & MCP

```sh
cd efaturad
# Print OpenAPI 3.1 (or add --3.0 for OpenAPI 3.0.3)
go run . openapi

# Relay a running efaturad's MCP tools over stdio (uses reader token only)
EFATURAD_TOKEN=... go run . mcp --url http://127.0.0.1:8080/mcp
```

## Schema verification against official AT WSDLs

Every SOAP body generated by `efatura` is validated against every matching `<schema>` element extracted from AT's official `Comunicacao_Series*.wsdl`, `Fatcorews*.wsdl`, and `DocumentosTransporte*.wsdl` files using `xmllint`:

```sh
EFATURA_WSDL=/path/to/at-wsdls go test -v -run TestTheSchemas ./...
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
