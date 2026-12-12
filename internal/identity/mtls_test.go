package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestIssueSVID_TTLBounds(t *testing.T) {
	auth, err := NewAuthority("bsq.local")
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	id, err := NewWorkloadID("bsq.local", "alpha", "builder", "b-1")
	if err != nil {
		t.Fatalf("NewWorkloadID: %v", err)
	}

	if _, _, err := auth.IssueSVID(id, 2*time.Hour); err == nil {
		t.Fatal("expected error for TTL exceeding MaxSVIDTTL")
	}

	_, leaf, err := auth.IssueSVID(id, 0)
	if err != nil {
		t.Fatalf("IssueSVID default TTL: %v", err)
	}
	gotID, err := ExtractWorkloadID(leaf)
	if err != nil {
		t.Fatalf("ExtractWorkloadID: %v", err)
	}
	if !gotID.Equal(id) {
		t.Fatalf("got %s, want %s", gotID, id)
	}
}

func TestMTLS_LoopbackHandshake(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	auth, err := NewAuthority("bsq.local", WithAuthorityClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}

	srvID, _ := NewWorkloadID("bsq.local", "alpha", "cos", "cos-1")
	cliID, _ := NewWorkloadID("bsq.local", "alpha", "builder", "b-1")

	srvCert, _, err := auth.IssueSVID(srvID, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueSVID server: %v", err)
	}
	cliCert, _, err := auth.IssueSVID(cliID, 15*time.Minute)
	if err != nil {
		t.Fatalf("IssueSVID client: %v", err)
	}

	revocations := NewRevocationStore()

	runHandshake := func(srvCfg, cliCfg *tls.Config) error {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
		if err != nil {
			return err
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer conn.Close()
			tlsConn := conn.(*tls.Conn)
			if err := tlsConn.Handshake(); err != nil {
				srvErr <- err
				return
			}
			_, _ = io.WriteString(tlsConn, "ok")
			srvErr <- nil
		}()

		conn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
		if err != nil {
			<-srvErr
			return err
		}
		defer conn.Close()
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			<-srvErr
			return err
		}
		return <-srvErr
	}

	t.Run("valid mutual TLS 1.3", func(t *testing.T) {
		srvCfg, _ := auth.ServerTLSConfig(srvCert, TLSConfigOptions{
			ExpectedPeerID: &cliID,
			Revocations:    revocations,
		})
		cliCfg, _ := auth.ClientTLSConfig(cliCert, TLSConfigOptions{
			ExpectedPeerID: &srvID,
			Revocations:    revocations,
		})
		if err := runHandshake(srvCfg, cliCfg); err != nil {
			t.Fatalf("expected valid mTLS handshake, got: %v", err)
		}
	})

	t.Run("expired client SVID rejected", func(t *testing.T) {
		future := now.Add(20 * time.Minute)
		srvCfg, _ := auth.ServerTLSConfig(srvCert, TLSConfigOptions{
			Now: func() time.Time { return future },
		})
		cliCfg, _ := auth.ClientTLSConfig(cliCert, TLSConfigOptions{
			Now: func() time.Time { return future },
		})
		if err := runHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("expected expired SVID to be rejected")
		}
	})

	t.Run("wrong trust domain rejected", func(t *testing.T) {
		otherAuth, err := NewAuthority("evil.local", WithAuthorityClock(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("NewAuthority evil: %v", err)
		}
		evilID, _ := NewWorkloadID("evil.local", "alpha", "builder", "b-evil")
		evilCert, _, err := otherAuth.IssueSVID(evilID, 15*time.Minute)
		if err != nil {
			t.Fatalf("IssueSVID evil: %v", err)
		}

		srvCfg, _ := auth.ServerTLSConfig(srvCert, TLSConfigOptions{})
		cliCfg, _ := auth.ClientTLSConfig(evilCert, TLSConfigOptions{
			AllowedTrustDomains: []string{"bsq.local"},
		})
		if err := runHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("expected wrong trust domain SVID to be rejected")
		}
	})

	t.Run("revoked client SVID rejected", func(t *testing.T) {
		revStore := NewRevocationStore()
		revStore.RevokeWorkload(cliID.String())

		srvCfg, _ := auth.ServerTLSConfig(srvCert, TLSConfigOptions{
			Revocations: revStore,
		})
		cliCfg, _ := auth.ClientTLSConfig(cliCert, TLSConfigOptions{
			Revocations: revStore,
		})
		if err := runHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("expected revoked SVID to be rejected")
		}
	})

	t.Run("missing SPIFFE SAN rejected", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(999),
			Subject:               pkix.Name{CommonName: "no-san"},
			NotBefore:             now.Add(-1 * time.Minute),
			NotAfter:              now.Add(10 * time.Minute),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, auth.CACert(), pub, auth.caKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		noSANCert := tls.Certificate{
			Certificate: [][]byte{der, auth.CACert().Raw},
			PrivateKey:  priv,
		}
		srvCfg, _ := auth.ServerTLSConfig(srvCert, TLSConfigOptions{})
		cliCfg, _ := auth.ClientTLSConfig(noSANCert, TLSConfigOptions{})
		if err := runHandshake(srvCfg, cliCfg); err == nil {
			t.Fatal("expected SVID without SPIFFE URI SAN to be rejected")
		}
	})
}

func TestExtractWorkloadID_Errors(t *testing.T) {
	if _, err := ExtractWorkloadID(nil); !errors.Is(err, ErrMissingSPIFFESAN) {
		t.Fatalf("expected ErrMissingSPIFFESAN, got %v", err)
	}
	w1, _ := NewWorkloadID("bsq.local", "p", "builder", "1")
	w2, _ := NewWorkloadID("bsq.local", "p", "builder", "2")
	cert := &x509.Certificate{URIs: []*url.URL{w1.URI(), w2.URI()}}
	if _, err := ExtractWorkloadID(cert); !errors.Is(err, ErrMultipleSPIFFESANs) {
		t.Fatalf("expected ErrMultipleSPIFFESANs, got %v", err)
	}
}
