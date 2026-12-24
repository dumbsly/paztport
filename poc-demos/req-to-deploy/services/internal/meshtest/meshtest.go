// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package meshtest makes the mesh's policy material for tests, in process, from the policy the demo commits:
// the routes of paths.yaml and the operation tables beside it. It writes what the keygen and the policy tool
// write, in the same files, TLS identities under one CA included, so the services under test load it as they
// load the tools' own.
package meshtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
)

// Now is the time the material is made at, in milliseconds since the Unix epoch. It is current for an hour.
const Now int64 = 1767225600000

const rootID = "test-root"

// Material is one set of the mesh's material, written to files.
type Material struct {
	// KeysDir and PolicyDir hold the files, as the keygen and the policy tool lay them out.
	KeysDir, PolicyDir string
	// Routes are the routes paths.yaml allows, each as its route text, in the file's order.
	Routes []string
	// Origins are the first nodes of Routes, each once.
	Origins []string
	// Keys are the services' private keys, by service.
	Keys map[string]keys.Private

	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
}

// TLSDir returns the directory of the TLS identities, as the keygen lays it out.
func (m *Material) TLSDir() string {
	return filepath.Join(m.KeysDir, "tls")
}

// PolicyDir returns the directory of the mesh policy the demo commits, policies/mesh beside the module, found
// from the working directory of the test.
func PolicyDir(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "..", "policies", "mesh")
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("no go.mod at or above the working directory")
		}
		dir = up
	}
}

// New makes material for the mesh policy in the directory from, current for an hour from Now: every route of
// its paths.yaml and every operation table ops-<service>.json beside it is a leaf of the tree whose root it
// signs. Services that load it read a clock held near Now.
func New(t testing.TB, from string) *Material {
	t.Helper()
	return NewAt(t, from, Now)
}

// NewAt makes material as New does, current for an hour from now, in milliseconds since the Unix epoch: the
// system's time, for services that read the system's clock.
func NewAt(t testing.TB, from string, now int64) *Material {
	t.Helper()
	dir := t.TempDir()
	m := &Material{KeysDir: filepath.Join(dir, "keys"), PolicyDir: filepath.Join(dir, "policy"),
		Keys: map[string]keys.Private{}}
	for _, d := range []string{m.KeysDir, m.PolicyDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(m.TLSDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	m.newCA(t)
	nodes := readPaths(t, filepath.Join(from, "paths.yaml"))
	m.Origins = Origins(t, from)
	services := map[string]string{}
	for _, route := range nodes {
		m.Routes = append(m.Routes, policy.JoinRoute(route...))
		for _, node := range route {
			if svc := policy.Service(node); services[svc] == "" {
				m.Keys[svc] = genKey(t)
				services[svc] = m.Keys[svc].Public().Text()
				write(t, filepath.Join(m.KeysDir, svc+".key"), []byte(m.Keys[svc].Text()+"\n"))
				m.Identity(t, svc)
			}
		}
	}

	// The tables are copied as they are: a table is hashed as read, so its leaf is the committed file's.
	tables := map[string]string{} // each service with a table, to the table's route
	files, err := filepath.Glob(filepath.Join(from, "ops-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no operation tables in %s: %v", from, err)
	}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		table, err := policy.ReadOperationTable(b)
		if err != nil {
			t.Fatal(err)
		}
		route, err := table.Route()
		if err != nil {
			t.Fatal(err)
		}
		tables[table.Service] = policy.JoinRoute(route...)
		write(t, filepath.Join(m.PolicyDir, filepath.Base(file)), b)
	}

	policyKey := genKey(t)
	pin := policyKey.Public().Text()
	write(t, filepath.Join(m.KeysDir, "policy.pub"), []byte(pin+"\n"))
	keyring, err := policy.SignKeyring(services, pin, now+3600000, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(m.KeysDir, "keyring.json"), keyring.File)

	leaves := slices.Concat(m.Routes, slices.Sorted(maps.Values(tables)))
	root, proofs := tree(t, leaves)
	signed, err := policy.SignRoot(root, rootID, now+3600000, policyKey)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(m.PolicyDir, "root.json"), signed.File)

	// A service's bundle holds the proof of each route it is the caller on, of its own table, and of the table
	// of each service it calls.
	for svc := range services {
		held := map[string]policy.Proof{}
		if route, ok := tables[svc]; ok {
			held[route] = proofs[route]
		}
		for i, route := range nodes {
			if policy.Service(route[len(route)-2]) != svc {
				continue
			}
			held[m.Routes[i]] = proofs[m.Routes[i]]
			if table, ok := tables[policy.Service(route[len(route)-1])]; ok {
				held[table] = proofs[table]
			}
		}
		write(t, filepath.Join(m.PolicyDir, "proofs-"+svc+".json"), bundle(t, svc, held))
	}
	return m
}

// Origins returns the services that may start a request tree under the mesh policy in the directory from: the
// first node of each route of its paths.yaml, each once, in the file's order.
func Origins(t testing.TB, from string) []string {
	t.Helper()
	var origins []string
	for _, route := range readPaths(t, filepath.Join(from, "paths.yaml")) {
		if !slices.Contains(origins, route[0]) {
			origins = append(origins, route[0])
		}
	}
	return origins
}

// newCA makes the mesh's CA and writes its certificate, tls/ca.crt.
func (m *Material) newCA(t testing.TB) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if m.ca, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	m.caKey = key
	write(t, filepath.Join(m.TLSDir(), "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Identity issues a TLS identity called name under the mesh's CA and writes it, tls/<name>.crt and
// tls/<name>.key: a certificate for a server and a client whose subject's common name is name, as the keygen
// issues one to each service and to each name given it as --tls-only. A name issued twice gets a new identity.
func (m *Material) Identity(t testing.TB, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, m.ca, &key.PublicKey, m.caKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(m.TLSDir(), name+".crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, filepath.Join(m.TLSDir(), name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

// readPaths reads the routes of a paths.yaml that holds nothing but comments, the line "paths:" and one
// "- [node, node, ...]" line for each route, which is all the demo's file holds. It fails on any other line,
// so a file that grows past this reader is noticed.
func readPaths(t testing.TB, path string) [][]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var routes [][]string
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "paths:" {
			continue
		}
		list, ok := strings.CutPrefix(line, "- [")
		list, closed := strings.CutSuffix(list, "]")
		if !ok || !closed {
			t.Fatalf("%s: this reader does not read the line %q", path, line)
		}
		var route []string
		for node := range strings.SplitSeq(list, ",") {
			node = strings.TrimSpace(node)
			if err := policy.ValidNode(node); err != nil {
				t.Fatalf("%s: %q is not a route node: %v", path, node, err)
			}
			route = append(route, node)
		}
		if len(route) < 2 {
			t.Fatalf("%s: the route %q has fewer than two nodes", path, line)
		}
		routes = append(routes, route)
	}
	if len(routes) == 0 {
		t.Fatalf("%s holds no route", path)
	}
	return routes
}

// tree builds a salted Merkle tree over routes, padded to a power of two with leaves no route hashes to, and
// returns its root and each route's proof.
func tree(t testing.TB, routes []string) ([]byte, map[string]policy.Proof) {
	t.Helper()
	width := 1
	for width < len(routes) {
		width *= 2
	}
	salts := make([][]byte, len(routes))
	level := make([][]byte, width)
	for i := range level {
		if i >= len(routes) {
			level[i] = make([]byte, 32)
			continue
		}
		salts[i] = make([]byte, 16)
		rand.Read(salts[i])
		leaf, err := policy.LeafHash(salts[i], routes[i])
		if err != nil {
			t.Fatal(err)
		}
		level[i] = leaf
	}
	b64 := base64.RawURLEncoding.EncodeToString
	proofs := make(map[string]policy.Proof, len(routes))
	for i, route := range routes {
		proofs[route] = policy.Proof{LeafSalt: b64(salts[i]), RootID: rootID}
	}
	at := make([]int, len(routes)) // each route's node in the level being hashed
	for i := range at {
		at[i] = i
	}
	for len(level) > 1 {
		for i, route := range routes {
			p := proofs[route]
			p.Siblings = append(p.Siblings, b64(level[at[i]^1]))
			// L says the working hash is the left of the pair.
			if at[i]%2 == 0 {
				p.Dirs += "L"
			} else {
				p.Dirs += "R"
			}
			proofs[route] = p
			at[i] /= 2
		}
		next := make([][]byte, len(level)/2)
		for i := range next {
			next[i] = policy.NodeHash(level[2*i], level[2*i+1])
		}
		level = next
	}
	return level[0], proofs
}

// bundle returns the proof bundle file of service, holding proofs. Routes and names are ASCII with no quote
// or backslash, since each is made of route nodes and base64url, so they are written as they are.
func bundle(t testing.TB, service string, proofs map[string]policy.Proof) []byte {
	t.Helper()
	var members []string
	for _, route := range slices.Sorted(maps.Keys(proofs)) {
		b, err := proofs[route].Wire()
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, fmt.Sprintf("%q:%s", route, b))
	}
	return fmt.Appendf(nil, `{"proofs":{%s},"rootId":%q,"service":%q}`+"\n", strings.Join(members, ","), rootID,
		service)
}

// genKey returns a new private key.
func genKey(t testing.TB) keys.Private {
	t.Helper()
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// write writes b to path, readable by its owner alone.
func write(t testing.TB, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeFile writes the file form file gives to path.
func writeFile(t testing.TB, path string, file func() ([]byte, error)) {
	t.Helper()
	b, err := file()
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, b)
}
