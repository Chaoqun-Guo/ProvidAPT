// Copyright (c) 2026 Chaoqun-Guo
// SPDX-License-Identifier: Apache-2.0

// Package mgmt implements the ProvidAPT remote management
// architecture with gRPC, dynamic policy delivery, and mTLS.
package mgmt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/Chaoqun-Guo/ProvidAPT/pkg/certauth"
)

// loadTLSConfig loads TLS configuration with optional mutual auth.
func loadTLSConfig(cfg *ServerConfig) (*tls.Config, error) {
	// Load server certificate and key. Only generate an ephemeral self-signed
	// certificate when neither CertFile nor KeyFile is configured.
	var (
		cert tls.Certificate
		err  error
	)
	if strings.TrimSpace(cfg.CertFile) != "" || strings.TrimSpace(cfg.KeyFile) != "" {
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server cert/key: %w", err)
		}
	} else {
		cert, err = generateSelfSignedCert()
		if err != nil {
			return nil, fmt.Errorf("generate self-signed cert: %w", err)
		}
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	if cfg.RequireClientCert {
		if strings.TrimSpace(cfg.CAFile) != "" {
			caCert, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read client CA file: %w", err)
			}
			caPool := x509.NewCertPool()
			if !caPool.AppendCertsFromPEM(caCert) {
				return nil, fmt.Errorf("parse client CA file %q: no valid certificates found", cfg.CAFile)
			}
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
			tlsCfg.ClientCAs = caPool
			log.Printf("[mgmt] mTLS: client cert required with CA verification")
		} else {
			tlsCfg.ClientAuth = tls.RequireAnyClientCert
			log.Printf("[mgmt] WARNING: mTLS client cert required without CAFile configured; trusting VerifyPeerCertificate callback")
		}
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("client certificate required")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse client certificate: %w", err)
			}
			fingerprint := normalizeCertFingerprint(fingerprintCertificate(cert))
			for _, revoked := range cfg.RevokedClientCertFingerprints {
				if fingerprint != "" && fingerprint == normalizeCertFingerprint(revoked) {
					return fmt.Errorf("client certificate revoked: %s", fingerprint)
				}
			}
			if cfg.ClientCertRevoked != nil && cfg.ClientCertRevoked(cert) {
				return fmt.Errorf("client certificate revoked: %s", fingerprint)
			}
			return nil
		}
	}

	return tlsCfg, nil
}

// clientIdentity extracts the client identity from the gRPC context.
func clientIdentity(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok {
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			if len(tlsInfo.State.VerifiedChains) > 0 {
				cn := tlsInfo.State.VerifiedChains[0][0].Subject.CommonName
				return fmt.Sprintf("CN=%s", cn)
			}
		}
	}
	return "unknown"
}

// Self-signed certificate generator (development only)

func clientCertFingerprint(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok {
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			if len(tlsInfo.State.PeerCertificates) > 0 {
				return fingerprintCertificate(tlsInfo.State.PeerCertificates[0])
			}
		}
	}
	return ""
}

func fingerprintCertificate(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for index, item := range sum {
		parts[index] = fmt.Sprintf("%02X", item)
	}
	return strings.Join(parts, ":")
}

func normalizeCertFingerprint(value string) string {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, "-", ":")
	if strings.Contains(value, ":") {
		parts := strings.Split(value, ":")
		normalized := make([]string, 0, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part != "" {
				normalized = append(normalized, part)
			}
		}
		return strings.Join(normalized, ":")
	}
	if len(value) == 64 {
		parts := make([]string, 0, 32)
		for index := 0; index < len(value); index += 2 {
			parts = append(parts, value[index:index+2])
		}
		return strings.Join(parts, ":")
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (s *Server) isClientCertRevoked(cert *x509.Certificate) bool {
	fingerprint := normalizeCertFingerprint(fingerprintCertificate(cert))
	if fingerprint == "" {
		return false
	}
	s.telemetry.mu.Lock()
	defer s.telemetry.mu.Unlock()
	for _, snapshot := range s.telemetry.Agents {
		if normalizeEnrollmentStatus(snapshot.EnrollmentStatus) == "revoked" &&
			normalizeCertFingerprint(snapshot.CertFingerprint) == fingerprint {
			return true
		}
	}
	return false
}

func generateSelfSignedCert() (tls.Certificate, error) {
	// Try persistent certauth (production use)
	certDir := filepath.Join(os.TempDir(), "providapt-certs")
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return tls.Certificate{}, fmt.Errorf("create cert dir: %w", err)
	}

	caDir := filepath.Join(certDir, "ca")
	srvDir := filepath.Join(certDir, "server")
	cliDir := filepath.Join(certDir, "client")

	cfg := &certauth.Config{
		CADir:      caDir,
		ServerDir:  srvDir,
		ClientDir:  cliDir,
		ValidYears: 10,
		KeyBits:    4096,
	}

	certFile, keyFile, _, err := certauth.Initialize(cfg)
	if err == nil {
		log.Printf("[mgmt] using certauth-generated certificates in %s", certDir)
		return tls.LoadX509KeyPair(certFile, keyFile)
	}

	// Fallback: ephemeral self-signed cert (dev only)
	log.Printf("[mgmt] certauth init failed (%v); generating ephemeral self-signed cert", err)
	return generateEphemeralCert()
}

// generateEphemeralCert creates an in-memory self-signed certificate for development use.
func generateEphemeralCert() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"ProvidAPT"},
			CommonName:   "providapt-dev",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create cert: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
	}, nil
}

// Client (for management center)

// ClientConfig for connecting to the proviAPT management server.
type ClientConfig struct {
	ServerAddr string
	CertFile   string
	KeyFile    string
	CAFile     string
	ServerName string
}

// NewClient creates a mTLS-secured gRPC client connection.
func NewClient(cfg *ClientConfig) (*grpc.ClientConn, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load client cert: %w", err)
	}

	caPool := x509.NewCertPool()
	if strings.TrimSpace(cfg.CAFile) != "" {
		caData, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		if !caPool.AppendCertsFromPEM(caData) {
			return nil, fmt.Errorf("parse CA file %q: no valid certificates found", cfg.CAFile)
		}
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   cfg.ServerName,
		MinVersion:   tls.VersionTLS12,
	}

	conn, err := grpc.Dial(cfg.ServerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
	)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}

	return conn, nil
}
