# Security

efatura talks to Portugal's Autoridade Tributária e Aduaneira (AT) web services (`fatcorews` and
`SeriesWS`) with taxpayer credentials, client TLS certificates and invoice data. Report any weakness
privately.

## Reporting

Use **Report a vulnerability** on this repository's Security tab. GitHub keeps the report private
between you and the maintainers. Do not open a public issue for it. Leave real NIFs, passwords,
certificates and invoice data out of the report, and describe the problem with made-up values.

We answer within a week, and say what we will do and when.

Examples of what to report:

- AT credentials, client private keys, or API bearer tokens appearing in logs, error messages or HTTP
  responses;
- `efaturad` sending a mutating SOAP request to AT without the approver's confirmation token;
- WS-Security encryption, mTLS verification, or request validation accepting malformed or unsafe input;
- XML marshaling letting a field alter the SOAP envelope structure instead of being written as text.

## Using efatura safely

- Always test against AT's test environment (`EnvTest`, ports 722 and 723) before pointing a client at
  production (`EnvProd`, ports 422 and 423).
- Keep AT sub-user passwords (`WSE` / `WFA` profiles) and mTLS private keys out of source control and
  command-line arguments. `efaturad serve` reads secrets from environment variables and unsets them at
  startup.
- Keep `efaturad`'s reader token (`EFATURAD_TOKEN`) and approver token (`EFATURAD_APPROVER_TOKEN`)
  separate: give AI tools only the reader token so no write reaches AT without a human confirming it.
- Only the latest release gets fixes.
