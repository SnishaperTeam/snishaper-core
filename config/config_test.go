package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestVerifyChainOnlyRejectsEmptyChain(t *testing.T) {
	if err := VerifyChainOnly(nil); err == nil {
		t.Fatal("expected error for empty certificate chain")
	}
}

func TestVerifyChainOnlyRejectsSelfSigned(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "self-signed.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainOnly([]*x509.Certificate{cert}); err == nil {
		t.Fatal("expected self-signed certificate to be rejected")
	}
}

func TestVerifyChainAgainstEnforcesHostname(t *testing.T) {
	caKey, caCert := newCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	leaf := newLeaf(t, caCert, caKey, "dns.example.net")

	// 匹配主机名：通过
	if err := verifyChainAgainst(roots, "dns.example.net", []*x509.Certificate{leaf}); err != nil {
		t.Fatalf("expected matching hostname to pass: %v", err)
	}
	// 主机名不匹配：必须拒绝（仅链校验会放行任意 CA 证书）
	if err := verifyChainAgainst(roots, "other.example", []*x509.Certificate{leaf}); err == nil {
		t.Fatal("expected hostname mismatch to be rejected")
	}
	// 空主机名（链校验语义）：同一叶子证书通过
	if err := verifyChainAgainst(roots, "", []*x509.Certificate{leaf}); err != nil {
		t.Fatalf("expected chain-only verification to pass: %v", err)
	}
}

func newCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func newLeaf(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, dnsName string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestMapNAT64Addr(t *testing.T) {
	if got, ok := MapNAT64Addr("1.2.3.4", ""); got != "1.2.3.4" || !ok {
		t.Fatalf("empty prefix: got %q ok=%v", got, ok)
	}
	got, ok := MapNAT64Addr("192.0.2.1", "64:ff9b::/96")
	if !ok {
		t.Fatal("expected mapping success")
	}
	if got != "64:ff9b::c000:201" {
		t.Fatalf("unexpected NAT64 mapping: %q", got)
	}
	if got, ok := MapNAT64Addr("2001:db8::1", "64:ff9b::/96"); got != "2001:db8::1" || ok {
		t.Fatalf("ipv6 input should pass through unchanged, got %q ok=%v", got, ok)
	}
	if got, _ := MapNAT64Addr("example.com", "64:ff9b::/96"); got != "example.com" {
		t.Fatalf("hostname should pass through, got %q", got)
	}
}

func TestHalfCloseTCPConn(t *testing.T) {
	client, server := newTCPPair(t)
	defer client.Close()
	defer server.Close()
	HalfClose(client)
	buf := make([]byte, 1)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := server.Read(buf); err == nil {
		t.Fatal("expected EOF after HalfClose")
	}
}

func newTCPPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ch <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case server = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("accept timeout")
	}
	return client, server
}
