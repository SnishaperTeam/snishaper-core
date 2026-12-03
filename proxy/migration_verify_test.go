package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// TestMigrationPeerVerifierRejectsUntrustedChain ensures migration mode no
// longer accepts an arbitrary upstream certificate on a full (non-resumed)
// handshake.
func TestMigrationPeerVerifierRejectsUntrustedChain(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "migration.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"migration.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	verify := migrationPeerVerifier("migration.test", CertVerifyConfig{})
	if err := verify([][]byte{der}, nil); err == nil {
		t.Fatal("self-signed certificate was accepted")
	}

	// The explicit opt-out still works for users who need an untrusted peer.
	allow := migrationPeerVerifier("migration.test", CertVerifyConfig{AllowUnknownAuthority: true})
	if allow != nil {
		if err := allow([][]byte{der}, nil); err != nil {
			t.Fatalf("AllowUnknownAuthority rejected the certificate: %v", err)
		}
	}
}
