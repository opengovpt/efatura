package efatura

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"time"
)

// UsernameToken is the encrypted AT WS-Security UsernameToken element placed in the SOAP Header.
type UsernameToken struct {
	Username string
	Password string
	Nonce    string
	Created  string
}

// minATRSABits is the minimum accepted RSA modulus size for AT's WS-Security public key.
// AT's production and test certificates use 2048-bit RSA keys.
const minATRSABits = 1024

// BuildUsernameToken builds an encrypted AT WS-Security UsernameToken using a fresh random
// 16-byte AES-128 key Ks:
//   - Nonce    = base64(RSA-PKCS1v15-Encrypt(atPubKey, Ks))
//   - Password = base64(AES-128-ECB-PKCS7(Ks, password))
//   - Created  = base64(AES-128-ECB-PKCS7(Ks, now.UTC().Format("2006-01-02T15:04:05.000Z")))
func BuildUsernameToken(username, password string, atPubKey *rsa.PublicKey, now time.Time) (UsernameToken, error) {
	if username == "" {
		return UsernameToken{}, errors.New("efatura: AT username is required")
	}
	if password == "" {
		return UsernameToken{}, errors.New("efatura: AT password is required")
	}
	if atPubKey == nil || atPubKey.N == nil {
		return UsernameToken{}, errors.New("efatura: AT RSA public key is required")
	}
	if atPubKey.N.BitLen() < minATRSABits {
		return UsernameToken{}, fmt.Errorf("efatura: AT RSA public key must be at least %d bits", minATRSABits)
	}

	var ks [16]byte
	if _, err := rand.Read(ks[:]); err != nil {
		return UsernameToken{}, fmt.Errorf("efatura: generate session key: %w", err)
	}

	encKey, err := rsa.EncryptPKCS1v15(rand.Reader, atPubKey, ks[:])
	if err != nil {
		return UsernameToken{}, fmt.Errorf("efatura: encrypt WS-Security nonce: %w", err)
	}

	encPass, err := aesECBEncryptPKCS7(ks[:], []byte(password))
	if err != nil {
		return UsernameToken{}, fmt.Errorf("efatura: encrypt WS-Security password: %w", err)
	}

	created := now.UTC().Format("2006-01-02T15:04:05.000Z")
	encCreated, err := aesECBEncryptPKCS7(ks[:], []byte(created))
	if err != nil {
		return UsernameToken{}, fmt.Errorf("efatura: encrypt WS-Security created timestamp: %w", err)
	}

	return UsernameToken{
		Username: username,
		Password: base64.StdEncoding.EncodeToString(encPass),
		Nonce:    base64.StdEncoding.EncodeToString(encKey),
		Created:  base64.StdEncoding.EncodeToString(encCreated),
	}, nil
}

// DecryptUsernameToken reverses BuildUsernameToken using the matching RSA private key.
// It is intended for tests and local AT mock servers.
func DecryptUsernameToken(tok UsernameToken, atPrivKey *rsa.PrivateKey) (username, password, created string, err error) {
	if atPrivKey == nil {
		return "", "", "", errors.New("efatura: RSA private key is required")
	}
	encKey, err := base64.StdEncoding.DecodeString(tok.Nonce)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decode nonce: %w", err)
	}
	ks, err := rsa.DecryptPKCS1v15(rand.Reader, atPrivKey, encKey)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decrypt nonce: %w", err)
	}
	if len(ks) != 16 {
		return "", "", "", fmt.Errorf("efatura: unexpected AES key length %d", len(ks))
	}

	encPass, err := base64.StdEncoding.DecodeString(tok.Password)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decode password: %w", err)
	}
	pass, err := aesECBDecryptPKCS7(ks, encPass)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decrypt password: %w", err)
	}

	encCreated, err := base64.StdEncoding.DecodeString(tok.Created)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decode created: %w", err)
	}
	cr, err := aesECBDecryptPKCS7(ks, encCreated)
	if err != nil {
		return "", "", "", fmt.Errorf("efatura: decrypt created: %w", err)
	}

	return tok.Username, string(pass), string(cr), nil
}

// ParseATPublicKey parses AT's RSA public key from PEM or DER bytes.
// It accepts X.509 certificates (e.g. ChavePublicaAT.cer), PKIX public keys, or PKCS#1 RSA public keys,
// scanning all PEM blocks when PEM-encoded and enforcing a minimum 1024-bit RSA modulus.
func ParseATPublicKey(data []byte) (*rsa.PublicKey, error) {
	if len(data) == 0 {
		return nil, errors.New("efatura: empty AT public key")
	}
	var sawPEM bool
	rest := data
	var lastErr error
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		pub, err := parseRSAPubKeyDER(block.Bytes)
		if err == nil {
			return pub, nil
		}
		lastErr = err
	}
	if sawPEM {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("efatura: unable to parse AT RSA public key from PEM")
	}
	return parseRSAPubKeyDER(data)
}

func parseRSAPubKeyDER(der []byte) (*rsa.PublicKey, error) {
	checkBits := func(pub *rsa.PublicKey) (*rsa.PublicKey, error) {
		if pub.N == nil || pub.N.BitLen() < minATRSABits {
			return nil, fmt.Errorf("efatura: AT RSA public key must be at least %d bits", minATRSABits)
		}
		return pub, nil
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("efatura: AT certificate does not contain an RSA public key")
		}
		return checkBits(pub)
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("efatura: AT public key is not RSA")
		}
		return checkBits(rsaPub)
	}
	if pub, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return checkBits(pub)
	}
	return nil, errors.New("efatura: unable to parse AT RSA public key (expected PEM or DER certificate or public key)")
}

// LoadClientCertificate parses a PEM-encoded client certificate and private key for AT mutual TLS.
func LoadClientCertificate(certPEM, keyPEM []byte) (tls.Certificate, error) {
	return tls.X509KeyPair(certPEM, keyPEM)
}

// ClientTLSConfig builds a TLS 1.2+ configuration with client certificate authentication for AT endpoints.
func ClientTLSConfig(clientCert tls.Certificate, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      rootCAs,
	}
}

// wsseHeaderXML is the SOAP Header XML representation of AT's WS-Security block.
type wsseHeaderXML struct {
	XMLName  xml.Name     `xml:"wss:Security"`
	XmlnsWSS string       `xml:"xmlns:wss,attr"`
	Token    wsseTokenXML `xml:"wss:UsernameToken"`
}

type wsseTokenXML struct {
	Username string `xml:"wss:Username"`
	Password string `xml:"wss:Password"`
	Nonce    string `xml:"wss:Nonce"`
	Created  string `xml:"wss:Created"`
}

func (t UsernameToken) headerXML() wsseHeaderXML {
	return wsseHeaderXML{
		XmlnsWSS: WSSecurityNS,
		Token:    wsseTokenXML(t),
	}
}

func aesECBEncryptPKCS7(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	pad := bs - (len(plaintext) % bs)
	padded := make([]byte, len(plaintext)+pad)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(pad)
	}
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += bs {
		block.Encrypt(out[i:i+bs], padded[i:i+bs])
	}
	return out, nil
}

func aesECBDecryptPKCS7(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, errors.New("invalid ciphertext block length")
	}
	out := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += bs {
		block.Decrypt(out[i:i+bs], ciphertext[i:i+bs])
	}
	pad := int(out[len(out)-1])
	if pad == 0 || pad > bs || pad > len(out) {
		return nil, errors.New("invalid PKCS#7 padding")
	}
	for i := len(out) - pad; i < len(out); i++ {
		if int(out[i]) != pad {
			return nil, errors.New("invalid PKCS#7 padding")
		}
	}
	return out[:len(out)-pad], nil
}
