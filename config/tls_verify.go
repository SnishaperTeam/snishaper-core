package config

import (
	"crypto/x509"
	"errors"
	"time"
)

// VerifyChainOnly 校验对端证书链是否可由系统根信任，不匹配主机名。
// 用于 SNI 可能被主动伪造的场景：只要求对方持有一张可信 CA 签发的证书。
func VerifyChainOnly(peerCerts []*x509.Certificate) error {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	return verifyChainAgainst(roots, "", peerCerts)
}

// VerifyChainAndHost 校验对端证书链可由系统根信任，且叶子证书匹配 host。
// SNI 未被伪造时应使用本函数而非 VerifyChainOnly：仅链校验会接受任意
// CA 签发的证书，等于对主动中间人放行。
func VerifyChainAndHost(host string, peerCerts []*x509.Certificate) error {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	return verifyChainAgainst(roots, host, peerCerts)
}

// verifyChainAgainst 校验证书链在给定根池下是否可信；dnsName 非空时还要求
// 叶子证书匹配该主机名（空串表示只验链，与 VerifyChainOnly 行为一致）。
// 根池由调用方注入以便测试，生产路径一律走系统根。
func verifyChainAgainst(roots *x509.CertPool, dnsName string, peerCerts []*x509.Certificate) error {
	if len(peerCerts) == 0 {
		return errors.New("no peer certificates")
	}
	if roots == nil {
		roots = x509.NewCertPool()
	}
	intermediates := x509.NewCertPool()
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}
	_, err := peerCerts[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		DNSName:       dnsName,
	})
	return err
}
