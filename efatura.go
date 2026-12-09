// Package efatura is a dependency-free Go toolkit for Portugal's Autoridade Tributária e Aduaneira (AT)
// invoicing and series web services:
//
//   - SeriesWS (Comunicacao_Series.wsdl, namespace http://at.gov.pt/): register, finalize, cancel and
//     query document series to obtain ATCUD validation codes.
//   - fatcorews (Fatcorews.wsdl, namespace http://factemi.at.min_financas.pt/documents): register,
//     change status and delete invoices, work documents and cash-VAT payments.
//   - Portaria n.º 195/2020: ATCUD formatting/validation and fiscal QR code generation, parsing and
//     validation.
//   - AT WS-Security UsernameToken encryption (RSA-PKCS1v15 Nonce + AES-128-ECB-PKCS7 Password and
//     Created) and mutual TLS helpers.
//
// Every request type implements Check() error, returning Problems naming every invalid field before
// any XML is marshaled or sent over the network.
package efatura

import "strings"

// Environment selects between AT's test (qualificação) and production endpoints.
type Environment string

const (
	// EnvTest targets AT's test/qualification endpoints (ports 722 and 723).
	EnvTest Environment = "test"
	// EnvProd targets AT's production endpoints (ports 422 and 423).
	EnvProd Environment = "prod"
)

// Official AT SOAP web service endpoints.
const (
	SeriesProdURL    = "https://servicos.portaldasfinancas.gov.pt:422/SeriesWSService"
	SeriesTestURL    = "https://servicos.portaldasfinancas.gov.pt:722/SeriesWSService"
	FatcoreProdURL   = "https://servicos.portaldasfinancas.gov.pt:423/fatcorews/ws/"
	FatcoreTestURL   = "https://servicos.portaldasfinancas.gov.pt:723/fatcorews/ws/"
	TransportProdURL = "https://servicos.portaldasfinancas.gov.pt:401/sgdtws/documentosTransporte/"
	TransportTestURL = "https://servicos.portaldasfinancas.gov.pt:701/sgdtws/documentosTransporte/"
)

// Protocol constants from the official AT WSDLs and Portaria n.º 195/2020.
const (
	// EFaturaMDVersion is the fixed web service schema version required by Fatcorews.wsdl.
	EFaturaMDVersion = "0.0.1"
	// ConsumidorFinal is the statutory Portuguese NIF used for unidentified final consumers.
	ConsumidorFinal = "999999990"
	// UnknownCountry is the statutory CustomerTaxIDCountry value when the customer's country is unknown.
	UnknownCountry = "Desconhecido"

	// SOAPEnvelopeNS is the SOAP 1.1 envelope namespace.
	SOAPEnvelopeNS = "http://schemas.xmlsoap.org/soap/envelope/"
	// WSSecurityNS is the WS-Security namespace expected by AT web services.
	WSSecurityNS = "http://schemas.xmlsoap.org/ws/2002/12/secext"
	// SeriesNS is the target namespace of Comunicacao_Series.wsdl.
	SeriesNS = "http://at.gov.pt/"
	// FatcoreNS is the target namespace of Fatcorews.wsdl.
	FatcoreNS = "http://factemi.at.min_financas.pt/documents"
	// TransportNS is the target namespace (and SOAPAction) of documentosTransporte.wsdl.
	TransportNS = "https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"
	// TransportSOAPAction is the SOAPAction header required by documentosTransporte.wsdl.
	TransportSOAPAction = "https://servicos.portaldasfinancas.gov.pt/sgdtws/documentosTransporte/"
)

// Problem names one validation error on a request, document or QR code.
type Problem struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p Problem) Error() string {
	if p.Field == "" {
		return p.Message
	}
	return p.Field + ": " + p.Message
}

// Problems is the list of every validation error found by Check.
type Problems []Problem

func (ps Problems) Error() string {
	parts := make([]string, len(ps))
	for i, p := range ps {
		parts[i] = p.Error()
	}
	return strings.Join(parts, "; ")
}

func (ps *Problems) add(field, msg string) {
	*ps = append(*ps, Problem{Field: field, Message: msg})
}

func (ps Problems) err() error {
	if len(ps) == 0 {
		return nil
	}
	return ps
}

// Code is an entry in an AT code table.
type Code struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

// Find looks up code in list.
func Find(list []Code, code string) (Code, bool) {
	for _, c := range list {
		if c.Code == code {
			return c, true
		}
	}
	return Code{}, false
}
