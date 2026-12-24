// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// Identity is one TLS identity of the mesh, as the keygen writes it under <keys>/tls: a certificate whose
// subject's common name is its holder's name, its private key, and the CA every mesh certificate is issued by.
type Identity struct {
	certificate tls.Certificate
	ca          *x509.CertPool
}

// LoadIdentity loads the identity called name from tlsDir: <name>.crt, <name>.key and ca.crt. A refusal names
// the file and never quotes it.
func LoadIdentity(tlsDir, name string) (Identity, error) {
	certificate, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, name+".crt"), filepath.Join(tlsDir, name+".key"))
	if err != nil {
		return Identity{}, fmt.Errorf("mesh: the TLS identity of %s in %s does not load", name, tlsDir)
	}
	ca, err := LoadCA(tlsDir)
	if err != nil {
		return Identity{}, err
	}
	return Identity{certificate: certificate, ca: ca}, nil
}

// LoadCA loads the mesh's CA certificate, ca.crt in tlsDir, as the one authority a mesh connection trusts.
func LoadCA(tlsDir string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("mesh: can't read the CA certificate: %w", err)
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(pem) {
		return nil, errors.New("mesh: the CA certificate file holds no certificate")
	}
	return ca, nil
}

// Server returns the TLS settings of a mesh listener: it presents the identity and requires of every client a
// certificate the mesh's CA issued, so each request comes with a peer.
func (i Identity) Server() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{i.certificate},
		ClientCAs:    i.ca,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
}

// Client returns an HTTP client that presents the identity and accepts only a server whose certificate the
// mesh's CA issued to the service named: the address a call is sent to is configuration, and the name checked
// is the receiver's, whatever host the address names.
func (i Identity) Client(service string) *http.Client {
	return ClientFor(&tls.Config{
		Certificates: []tls.Certificate{i.certificate},
		RootCAs:      i.ca,
		ServerName:   service,
		MinVersion:   tls.VersionTLS13,
	})
}

// ClientFor returns an HTTP client over the TLS settings given, with the timeouts the services use.
func ClientFor(settings *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: settings, ForceAttemptHTTP2: true},
	}
}

// peerOf returns the peer the transport authenticated for r: the service its client certificate names and the
// address it connected from. A request with no client certificate still has a peer, one that names no service,
// so the peer check runs and fails rather than being skipped.
func peerOf(r *http.Request) verify.Peer {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return verify.Peer{Inst: host}
	}
	return paztporthttp.PeerFromCertificate(r.TLS.PeerCertificates[0].Raw, host).Peer
}
