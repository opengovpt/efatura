package efatura_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/opengovpt/efatura"
)

func generateTestATKeyAndCert(t *testing.T) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test AT Public Key"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return priv, pemBytes, der
}

func TestParseATPublicKeyFormats(t *testing.T) {
	priv, certPEM, certDER := generateTestATKeyAndCert(t)

	pkixDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pkixPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})

	cases := []struct {
		name string
		data []byte
	}{
		{"PEM cert", certPEM},
		{"DER cert", certDER},
		{"PKIX PEM", pkixPEM},
		{"PKIX DER", pkixDER},
		{"PKCS1 PEM", pkcs1PEM},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := efatura.ParseATPublicKey(tc.data)
			if err != nil {
				t.Fatalf("ParseATPublicKey(%s): %v", tc.name, err)
			}
			if pub.N.Cmp(priv.PublicKey.N) != 0 || pub.E != priv.PublicKey.E {
				t.Fatalf("parsed key mismatch")
			}
		})
	}

	if _, err := efatura.ParseATPublicKey([]byte("not a key")); err == nil {
		t.Error("expected error on garbage key")
	}
}

func TestUsernameTokenRoundTrip(t *testing.T) {
	priv, _, _ := generateTestATKeyAndCert(t)
	now := time.Date(2026, 12, 9, 17, 45, 30, 123000000, time.UTC)

	passwords := []string{
		"a",
		"shortpass",
		"exactly16bytes!!", // exact AES block size -> full 16-byte PKCS#7 pad block
		"a-much-longer-password-spanning-multiple-aes-blocks-1234567890",
	}
	for _, pw := range passwords {
		tok1, err := efatura.BuildUsernameToken("599999993/1", pw, &priv.PublicKey, now)
		if err != nil {
			t.Fatalf("BuildUsernameToken(%q): %v", pw, err)
		}
		tok2, err := efatura.BuildUsernameToken("599999993/1", pw, &priv.PublicKey, now)
		if err != nil {
			t.Fatalf("BuildUsernameToken second call: %v", err)
		}
		if tok1.Nonce == tok2.Nonce || tok1.Password == tok2.Password {
			t.Fatalf("expected fresh random session key per call")
		}

		user, decPW, created, err := efatura.DecryptUsernameToken(tok1, priv)
		if err != nil {
			t.Fatalf("DecryptUsernameToken: %v", err)
		}
		if user != "599999993/1" || decPW != pw || created != "2026-12-09T17:45:30.123Z" {
			t.Fatalf("round-trip got (%q, %q, %q), want (%q, %q, %q)",
				user, decPW, created, "599999993/1", pw, "2026-12-09T17:45:30.123Z")
		}
	}
}
