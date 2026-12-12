package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"time"
)

const (
	// DefaultSVIDTTL is the default short-lived X.509 SVID lifetime.
	DefaultSVIDTTL = 15 * time.Minute
	// MaxSVIDTTL is the hard upper bound on X.509 SVID lifetimes (no long-lived static certs).
	MaxSVIDTTL = 1 * time.Hour
)

var (
	ErrSVIDExpired        = errors.New("SVID certificate expired or not yet valid")
	ErrUntrustedDomain    = errors.New("SVID trust domain is not allowed")
	ErrMissingSPIFFESAN   = errors.New("SVID certificate has no SPIFFE URI SAN")
	ErrMultipleSPIFFESANs = errors.New("SVID certificate has multiple URI SANs")
	ErrSVIDRevoked        = errors.New("SVID workload identity has been revoked")
	ErrUnexpectedPeerID   = errors.New("SVID workload identity does not match expected peer")
)

// Authority is an ephemeral Ed25519 SPIFFE Trust Authority that mints short-lived
// X.509 SVID certificates and builds mutual-TLS 1.3 configurations.
type Authority struct {
	TrustDomain string
	caCert      *x509.Certificate
	caKey       ed25519.PrivateKey
	caPool      *x509.CertPool
	now         func() time.Time
}

// AuthorityOption configures an Authority.
type AuthorityOption func(*Authority)

// WithAuthorityClock overrides the clock used by the Authority (primarily for tests).
func WithAuthorityClock(now func() time.Time) AuthorityOption {
	return func(a *Authority) {
		if now != nil {
			a.now = now
		}
	}
}

// NewAuthority creates a new ephemeral Ed25519 Trust Authority for trustDomain.
func NewAuthority(trustDomain string, opts ...AuthorityOption) (*Authority, error) {
	if err := validateTrustDomain(trustDomain); err != nil {
		return nil, err
	}
	a := &Authority{
		TrustDomain: trustDomain,
		now:         time.Now,
	}
	for _, opt := range opts {
		opt(a)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := a.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "bsq-spiffe-ca-" + trustDomain,
			Organization: []string{"BorderSquirrel"},
		},
		NotBefore:             now.Add(-1 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	a.caCert = caCert
	a.caKey = priv
	a.caPool = pool
	return a, nil
}

// CACert returns the Trust Authority's root X.509 certificate.
func (a *Authority) CACert() *x509.Certificate {
	return a.caCert
}

// CAPool returns a CertPool containing the Trust Authority's root certificate.
func (a *Authority) CAPool() *x509.CertPool {
	return a.caPool
}

// IssueSVID mints a short-lived Ed25519 X.509 SVID for id with the requested TTL.
// If ttl <= 0, DefaultSVIDTTL is used. TTLs exceeding MaxSVIDTTL are rejected.
func (a *Authority) IssueSVID(id WorkloadID, ttl time.Duration) (tls.Certificate, *x509.Certificate, error) {
	if err := id.Validate(); err != nil {
		return tls.Certificate{}, nil, err
	}
	if id.TrustDomain != a.TrustDomain {
		return tls.Certificate{}, nil, fmt.Errorf("%w: %q != authority %q", ErrUntrustedDomain, id.TrustDomain, a.TrustDomain)
	}
	if ttl <= 0 {
		ttl = DefaultSVIDTTL
	}
	if ttl > MaxSVIDTTL {
		return tls.Certificate{}, nil, fmt.Errorf("SVID TTL %s exceeds maximum %s", ttl, MaxSVIDTTL)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("generate SVID key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := a.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: id.String(),
		},
		NotBefore:             now.Add(-30 * time.Second),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{id.URI()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, pub, a.caKey)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("sign SVID certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse SVID certificate: %w", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, a.caCert.Raw},
		PrivateKey:  priv,
		Leaf:        leaf,
	}
	return tlsCert, leaf, nil
}

// TLSConfigOptions configures SPIFFE mTLS 1.3 verification for servers and clients.
type TLSConfigOptions struct {
	AllowedTrustDomains []string
	ExpectedPeerID      *WorkloadID
	Revocations         *RevocationStore
	Now                 func() time.Time
}

// ServerTLSConfig returns a TLS 1.3 server configuration enforcing mutual TLS and
// verifying the peer's SPIFFE URI SAN, trust domain, expiry, and revocation status.
func (a *Authority) ServerTLSConfig(cert tls.Certificate, opts TLSConfigOptions) (*tls.Config, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = a.now
	}
	verifier := a.peerVerifier(opts)
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{cert},
		ClientAuth:            tls.RequireAndVerifyClientCert,
		ClientCAs:             a.caPool,
		Time:                  nowFn,
		VerifyPeerCertificate: verifier,
	}, nil
}

// ClientTLSConfig returns a TLS 1.3 client configuration enforcing mutual TLS and
// verifying the server's SPIFFE URI SAN, trust domain, expiry, and revocation status.
// Hostname verification is replaced by cryptographic CA-chain + SPIFFE URI SAN verification.
func (a *Authority) ClientTLSConfig(cert tls.Certificate, opts TLSConfigOptions) (*tls.Config, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = a.now
	}
	verifier := a.peerVerifier(opts)
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		Certificates:          []tls.Certificate{cert},
		RootCAs:               a.caPool,
		Time:                  nowFn,
		InsecureSkipVerify:    true, // SPIFFE authenticates via VerifyPeerCertificate (CA chain + URI SAN), not DNS/IP SANs.
		VerifyPeerCertificate: verifier,
	}, nil
}

func (a *Authority) peerVerifier(opts TLSConfigOptions) func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	allowedDomains := opts.AllowedTrustDomains
	if len(allowedDomains) == 0 {
		allowedDomains = []string{a.TrustDomain}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = a.now
	}

	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("peer presented no certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("parse peer certificate: %w", err)
		}
		intermediates := x509.NewCertPool()
		for _, raw := range rawCerts[1:] {
			if c, err := x509.ParseCertificate(raw); err == nil {
				intermediates.AddCert(c)
			}
		}
		now := nowFn().UTC()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return fmt.Errorf("%w: now=%s valid=[%s, %s]", ErrSVIDExpired, now.Format(time.RFC3339), leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
		}
		verifyOpts := x509.VerifyOptions{
			Roots:         a.caPool,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, err := leaf.Verify(verifyOpts); err != nil {
			return fmt.Errorf("verify peer SVID chain: %w", err)
		}

		wid, err := ExtractWorkloadID(leaf)
		if err != nil {
			return err
		}
		if !slices.Contains(allowedDomains, wid.TrustDomain) {
			return fmt.Errorf("%w: %q", ErrUntrustedDomain, wid.TrustDomain)
		}
		if opts.ExpectedPeerID != nil && !wid.Equal(*opts.ExpectedPeerID) {
			return fmt.Errorf("%w: got %s, want %s", ErrUnexpectedPeerID, wid.String(), opts.ExpectedPeerID.String())
		}
		if opts.Revocations != nil && opts.Revocations.IsWorkloadRevoked(wid.String()) {
			return fmt.Errorf("%w: %s", ErrSVIDRevoked, wid.String())
		}
		return nil
	}
}

// ExtractWorkloadID extracts and validates the single SPIFFE WorkloadID from a certificate's URI SANs.
func ExtractWorkloadID(cert *x509.Certificate) (WorkloadID, error) {
	if cert == nil || len(cert.URIs) == 0 {
		return WorkloadID{}, ErrMissingSPIFFESAN
	}
	if len(cert.URIs) > 1 {
		return WorkloadID{}, fmt.Errorf("%w: got %d", ErrMultipleSPIFFESANs, len(cert.URIs))
	}
	return ParseWorkloadID(cert.URIs[0].String())
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return serial, nil
}
