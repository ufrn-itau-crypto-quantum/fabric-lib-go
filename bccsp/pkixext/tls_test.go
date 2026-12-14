/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pkixext_test

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/hyperledger/fabric-lib-go/bccsp/slhdsa"
	"github.com/stretchr/testify/require"
)

type tlsPKI struct {
	root, inter *x509.Certificate
	interKey    crypto.Signer
}

// newTLSPKI builds an SLH-DSA root and intermediate, as the TLS CA of an organization.
func newTLSPKI(t *testing.T, name string) tlsPKI {
	t.Helper()
	rootKey := slhdsaKey(t, slhdsa.SHA2_128f)
	root := issueCert(t, caTemplate(name+"-tlsroot"), nil, rootKey.Public(), rootKey)
	interKey := slhdsaKey(t, slhdsa.SHA2_128f)
	inter := issueCert(t, caTemplate(name+"-tlsinter"), root, interKey.Public(), rootKey)
	return tlsPKI{root: root, inter: inter, interKey: interKey}
}

// issueLeaf issues an ML-DSA-44 TLS certificate for host, valid for both roles unless usages says
// otherwise.
func (p tlsPKI) issueLeaf(t *testing.T, host string, usages ...x509.ExtKeyUsage) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	tpl := leafTemplate(host)
	tpl.DNSNames = []string{host}
	tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if len(usages) > 0 {
		tpl.ExtKeyUsage = usages
	}
	leaf := issueCert(t, tpl, p.inter, key.Public(), p.interKey)
	return leaf, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

func TestVerifyTLSPeer(t *testing.T) {
	pki := newTLSPKI(t, "org1")
	other := newTLSPKI(t, "org2")
	leaf, _ := pki.issueLeaf(t, "peer0.org1")
	clientOnly, _ := pki.issueLeaf(t, "client.org1", x509.ExtKeyUsageClientAuth)
	anchors := []*x509.Certificate{pki.root, pki.inter}
	serverOpts := func(name string) pkixext.TLSVerifyOptions {
		return pkixext.TLSVerifyOptions{Roots: anchors, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	}

	t.Run("leaf only, intermediate among the anchors", func(t *testing.T) {
		chains, err := pkixext.VerifyTLSPeer([][]byte{leaf.Raw}, serverOpts("peer0.org1"))
		require.NoError(t, err)
		require.NotEmpty(t, chains)
		require.True(t, chains[0][0].Equal(leaf))
	})
	t.Run("intermediate sent by the peer", func(t *testing.T) {
		opts := serverOpts("peer0.org1")
		opts.Roots = []*x509.Certificate{pki.root}
		chains, err := pkixext.VerifyTLSPeer([][]byte{leaf.Raw, pki.inter.Raw}, opts)
		require.NoError(t, err)
		require.Len(t, chains[0], 3)
	})
	t.Run("no hostname check without DNSName", func(t *testing.T) {
		_, err := pkixext.VerifyTLSPeer([][]byte{leaf.Raw}, serverOpts(""))
		require.NoError(t, err)
	})

	rejected := map[string]struct {
		raw  [][]byte
		opts func() pkixext.TLSVerifyOptions
		msg  string
	}{
		"no certificate": {nil, func() pkixext.TLSVerifyOptions { return serverOpts("peer0.org1") }, "no certificate"},
		"root of another PKI": {[][]byte{leaf.Raw}, func() pkixext.TLSVerifyOptions {
			o := serverOpts("peer0.org1")
			o.Roots = []*x509.Certificate{other.root, other.inter}
			return o
		}, "unknown authority"},
		"no path to the root": {[][]byte{leaf.Raw}, func() pkixext.TLSVerifyOptions {
			o := serverOpts("peer0.org1")
			o.Roots = []*x509.Certificate{pki.root}
			return o
		}, "unknown authority"},
		"expired": {[][]byte{leaf.Raw}, func() pkixext.TLSVerifyOptions {
			o := serverOpts("peer0.org1")
			o.CurrentTime = time.Now().Add(2 * time.Hour)
			return o
		}, "expired"},
		"client certificate used as server": {[][]byte{clientOnly.Raw}, func() pkixext.TLSVerifyOptions {
			return serverOpts("client.org1")
		}, "key usage"},
		"client certificate used as server without a key usage": {[][]byte{clientOnly.Raw}, func() pkixext.TLSVerifyOptions {
			return pkixext.TLSVerifyOptions{Roots: anchors, DNSName: "client.org1"}
		}, "key usage"},
		"hostname mismatch": {[][]byte{leaf.Raw}, func() pkixext.TLSVerifyOptions { return serverOpts("peer1.org1") }, "peer1.org1"},
		"malformed":         {[][]byte{[]byte("junk")}, func() pkixext.TLSVerifyOptions { return serverOpts("peer0.org1") }, "parse"},
	}
	for name, tc := range rejected {
		t.Run(name, func(t *testing.T) {
			_, err := pkixext.VerifyTLSPeer(tc.raw, tc.opts())
			require.ErrorContains(t, err, tc.msg)
		})
	}
}

func TestHasExternal(t *testing.T) {
	ec := ecdsaKey(t)
	ecRoot := issueCert(t, caTemplate("ec"), nil, ec.Public(), ec)
	ml, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mlRoot := issueCert(t, caTemplate("ml"), nil, ml.Public(), ml)
	pki := newTLSPKI(t, "org1")

	require.False(t, pkixext.HasExternal(nil))
	require.False(t, pkixext.HasExternal([]*x509.Certificate{ecRoot, mlRoot}))
	require.True(t, pkixext.HasExternal([]*x509.Certificate{ecRoot, pki.root}))
	ecUnderSLH := issueCert(t, caTemplate("ec-under-slh"), pki.root, ec.Public(), pki.interKey)
	require.True(t, pkixext.HasExternal([]*x509.Certificate{ecUnderSLH}))
}

func pemCert(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func TestParseCertificatesPEM(t *testing.T) {
	pki := newTLSPKI(t, "org1")
	bundle := append(pemCert(pki.root), []byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n")...)
	certs, err := pkixext.ParseCertificatesPEM(bundle, pemCert(pki.inter))
	require.NoError(t, err)
	require.Len(t, certs, 2)
	require.True(t, certs[1].Equal(pki.inter))
}

// handshake runs a TLS handshake over loopback TCP, has the client send one byte and the server
// read it, and returns the error of each side. Reading after the handshake surfaces a client
// certificate rejected by the server, which TLS 1.3 reports to the client only then.
func handshake(t *testing.T, client, server *tls.Config) (clientErr, serverErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		srv := tls.Server(conn, server)
		err = srv.Handshake()
		if err == nil {
			_, err = srv.Read(make([]byte, 1))
		}
		done <- err
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(conn, client)
	clientErr = cli.Handshake()
	if clientErr == nil {
		_, clientErr = cli.Write([]byte{1})
	}
	serverErr = <-done
	if clientErr == nil && serverErr != nil {
		_, clientErr = cli.Read(make([]byte, 1))
	}
	return clientErr, serverErr
}

func TestConfigureVerificationHandshake(t *testing.T) {
	pki := newTLSPKI(t, "org1")
	other := newTLSPKI(t, "org2")
	anchors := []*x509.Certificate{pki.root, pki.inter}
	_, serverCert := pki.issueLeaf(t, "orderer.org1")
	_, clientCert := pki.issueLeaf(t, "peer0.org1")
	_, strangerCert := other.issueLeaf(t, "peer0.org2")

	newServer := func(clientAuth tls.ClientAuthType, seen *[][]*x509.Certificate) *tls.Config {
		cfg := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   clientAuth,
			VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
				if seen != nil {
					*seen = chains
				}
				return nil
			},
		}
		pkixext.ConfigureServerVerification(cfg, anchors)
		return cfg
	}
	newClient := func(serverName string, certs ...tls.Certificate) *tls.Config {
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, Certificates: certs}
		pkixext.ConfigureClientVerification(cfg, anchors)
		return cfg
	}

	t.Run("mutual TLS", func(t *testing.T) {
		var seen [][]*x509.Certificate
		server := newServer(tls.RequireAndVerifyClientCert, &seen)
		require.Equal(t, tls.RequireAnyClientCert, server.ClientAuth)
		cErr, sErr := handshake(t, newClient("orderer.org1", clientCert).Clone(), server)
		require.NoError(t, cErr)
		require.NoError(t, sErr)
		require.Len(t, seen, 1)
		require.True(t, seen[0][len(seen[0])-1].Equal(pki.inter))
	})
	t.Run("server name mismatch", func(t *testing.T) {
		cErr, _ := handshake(t, newClient("orderer.org2", clientCert), newServer(tls.RequireAndVerifyClientCert, nil))
		require.ErrorContains(t, cErr, "orderer.org2")
	})
	t.Run("server of another PKI", func(t *testing.T) {
		client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "orderer.org1", Certificates: []tls.Certificate{clientCert}}
		pkixext.ConfigureClientVerification(client, []*x509.Certificate{other.root, other.inter})
		cErr, _ := handshake(t, client, newServer(tls.RequireAndVerifyClientCert, nil))
		require.ErrorContains(t, cErr, "unknown authority")
	})
	t.Run("client without certificate", func(t *testing.T) {
		_, sErr := handshake(t, newClient("orderer.org1"), newServer(tls.RequireAndVerifyClientCert, nil))
		require.Error(t, sErr)
	})
	t.Run("client of another PKI", func(t *testing.T) {
		_, sErr := handshake(t, newClient("orderer.org1", strangerCert), newServer(tls.RequireAndVerifyClientCert, nil))
		require.ErrorContains(t, sErr, "unknown authority")
	})
	t.Run("optional client certificate", func(t *testing.T) {
		server := newServer(tls.VerifyClientCertIfGiven, nil)
		require.Equal(t, tls.RequestClientCert, server.ClientAuth)
		cErr, sErr := handshake(t, newClient("orderer.org1"), server)
		require.NoError(t, cErr)
		require.NoError(t, sErr)
		_, sErr = handshake(t, newClient("orderer.org1", strangerCert), newServer(tls.VerifyClientCertIfGiven, nil))
		require.ErrorContains(t, sErr, "unknown authority")
	})
	t.Run("server name from the dialed address", func(t *testing.T) {
		base := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}}
		cErr, sErr := handshake(t, pkixext.ClientConfigFor(base, anchors, "127.0.0.1:7053"), newServer(tls.RequireAndVerifyClientCert, nil))
		require.NoError(t, cErr)
		require.NoError(t, sErr)
		require.Empty(t, base.ServerName)
		cErr, _ = handshake(t, pkixext.ClientConfigFor(base, anchors, "10.0.0.9:7053"), newServer(tls.RequireAndVerifyClientCert, nil))
		require.ErrorContains(t, cErr, "10.0.0.9")
		cErr, _ = handshake(t, pkixext.ClientConfigFor(base, anchors, "orderer.org1"), newServer(tls.RequireAndVerifyClientCert, nil))
		require.NoError(t, cErr)
	})
	t.Run("modes without verification are kept", func(t *testing.T) {
		cfg := &tls.Config{ClientAuth: tls.RequestClientCert}
		pkixext.ConfigureServerVerification(cfg, anchors)
		require.Equal(t, tls.RequestClientCert, cfg.ClientAuth)
		require.Nil(t, cfg.VerifyPeerCertificate)
		require.Nil(t, cfg.VerifyConnection)
	})
}

func TestX509KeyPairExternalKey(t *testing.T) {
	pki := newTLSPKI(t, "org1")
	key := slhdsaKey(t, slhdsa.SHA2_128f)
	tpl := leafTemplate("peer0.org1")
	leaf := issueCert(t, tpl, pki.inter, key.Public(), pki.interKey)
	keyDER, err := slhdsa.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	chainPEM := append(pemCert(leaf), pemCert(pki.inter)...)

	_, err = tls.X509KeyPair(chainPEM, keyPEM)
	require.Error(t, err, "crypto/tls does not load an SLH-DSA key")
	pair, err := pkixext.X509KeyPair(chainPEM, keyPEM)
	require.NoError(t, err)
	require.Len(t, pair.Certificate, 2)
	require.True(t, pair.Leaf.Equal(leaf))
	require.IsType(t, &slhdsa.PrivateKey{}, pair.PrivateKey)

	otherDER, err := slhdsa.MarshalPKCS8PrivateKey(slhdsaKey(t, slhdsa.SHA2_128f))
	require.NoError(t, err)
	_, err = pkixext.X509KeyPair(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER}))
	require.ErrorContains(t, err, "does not match")

	_, mlPair := pki.issueLeaf(t, "peer1.org1")
	mlKeyDER, err := x509.MarshalPKCS8PrivateKey(mlPair.PrivateKey)
	require.NoError(t, err)
	got, err := pkixext.X509KeyPair(pemCert(mlPair.Leaf), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mlKeyDER}))
	require.NoError(t, err, "keys crypto/x509 parses keep going through tls.X509KeyPair")
	require.IsType(t, &mldsa.PrivateKey{}, got.PrivateKey)
}

func TestTLSSchemesRecord(t *testing.T) {
	pkixext.RecordTLSScheme(pkixext.TLSScheme{Name: "test-b", Codepoint: 0xfe02})
	pkixext.RecordTLSScheme(pkixext.TLSScheme{Name: "test-a", Codepoint: 0xfe01})
	pkixext.RecordTLSScheme(pkixext.TLSScheme{Name: "test-b2", Codepoint: 0xfe02})
	var got []pkixext.TLSScheme
	for _, s := range pkixext.TLSSchemes() {
		if strings.HasPrefix(s.Name, "test-") {
			got = append(got, s)
		}
	}
	require.Equal(t, []pkixext.TLSScheme{{"test-a", 0xfe01}, {"test-b2", 0xfe02}}, got)
	require.Equal(t, "test-a(0xfe01)", got[0].String())
	require.Contains(t, pkixext.TLSSchemesLog(), pkixext.TLSSchemesLogPrefix+" ")
	require.Contains(t, pkixext.TLSSchemesLog(), "test-a(0xfe01), test-b2(0xfe02)")
}

// resumableHandshake runs one TLS connection in which the client reads one byte from the server,
// so that it stores the session ticket, and reports whether the session was resumed.
func resumableHandshake(t *testing.T, client, server *tls.Config) (resumed bool, clientErr, serverErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		srv := tls.Server(conn, server)
		err = srv.Handshake()
		if err == nil {
			_, err = srv.Write([]byte{1})
		}
		if err == nil {
			_, err = srv.Read(make([]byte, 1))
		}
		done <- err
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	cli := tls.Client(conn, client)
	clientErr = cli.Handshake()
	if clientErr == nil {
		_, clientErr = cli.Read(make([]byte, 1))
	}
	if clientErr == nil {
		_, clientErr = cli.Write([]byte{1})
	}
	serverErr = <-done
	return cli.ConnectionState().DidResume, clientErr, serverErr
}

// TestServerVerificationOnResumption has a client resume its session after the intermediate of its
// certificate expired, while the leaf is still valid. The server must verify the chain again.
func TestServerVerificationOnResumption(t *testing.T) {
	versions := []struct {
		name    string
		version uint16
	}{{"TLS 1.2", tls.VersionTLS12}, {"TLS 1.3", tls.VersionTLS13}}
	for _, kind := range keyKinds {
		for _, v := range versions {
			t.Run(kind.name+"/"+v.name, func(t *testing.T) {
				rootKey, interKey := kind.newKey(t), kind.newKey(t)
				root := issueCert(t, caTemplate("tlsroot"), nil, rootKey.Public(), rootKey)
				interTpl := caTemplate("tlsinter")
				interTpl.NotBefore = time.Now().Add(-time.Hour)
				interTpl.NotAfter = time.Now().Add(30 * time.Minute)
				inter := issueCert(t, interTpl, root, interKey.Public(), rootKey)
				issueECDSALeaf := func(host string) tls.Certificate {
					key := ecdsaKey(t)
					tpl := leafTemplate(host)
					tpl.DNSNames = []string{host}
					tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
					leaf := issueCert(t, tpl, inter, key.Public(), interKey)
					return tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: key, Leaf: leaf}
				}
				serverCert := issueECDSALeaf("orderer.org1")
				clientCert := issueECDSALeaf("peer0.org1")

				clock := time.Now()
				server := &tls.Config{
					MinVersion:   v.version,
					MaxVersion:   v.version,
					Certificates: []tls.Certificate{serverCert},
					ClientAuth:   tls.RequireAndVerifyClientCert,
					Time:         func() time.Time { return clock },
				}
				var callbacks int
				server.VerifyConnection = func(tls.ConnectionState) error {
					callbacks++
					return nil
				}
				pkixext.ConfigureServerVerification(server, []*x509.Certificate{root})
				client := &tls.Config{
					MinVersion:         v.version,
					MaxVersion:         v.version,
					ServerName:         "orderer.org1",
					Certificates:       []tls.Certificate{clientCert},
					ClientSessionCache: tls.NewLRUClientSessionCache(4),
				}
				pkixext.ConfigureClientVerification(client, []*x509.Certificate{root})

				resumed, cErr, sErr := resumableHandshake(t, client, server)
				require.NoError(t, cErr)
				require.NoError(t, sErr)
				require.False(t, resumed)

				resumed, cErr, sErr = resumableHandshake(t, client, server)
				require.NoError(t, cErr)
				require.NoError(t, sErr)
				require.True(t, resumed)
				require.Equal(t, 2, callbacks)

				clock = clock.Add(45 * time.Minute)
				resumed, _, sErr = resumableHandshake(t, client, server)
				require.True(t, resumed)
				require.ErrorContains(t, sErr, "expired")
			})
		}
	}
}

// TestVerifyTLSPeerDefaultsToServerAuth verifies certificates that allow one role. Without
// KeyUsages, only the server certificate is accepted.
func TestVerifyTLSPeerDefaultsToServerAuth(t *testing.T) {
	for _, kind := range keyKinds {
		t.Run(kind.name, func(t *testing.T) {
			rootKey, interKey := kind.newKey(t), kind.newKey(t)
			root := issueCert(t, caTemplate("tlsroot"), nil, rootKey.Public(), rootKey)
			inter := issueCert(t, caTemplate("tlsinter"), root, interKey.Public(), rootKey)
			issue := func(usage x509.ExtKeyUsage) [][]byte {
				tpl := leafTemplate("host.org1")
				tpl.DNSNames = []string{"host.org1"}
				tpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
				leaf := issueCert(t, tpl, inter, ecdsaKey(t).Public(), interKey)
				return [][]byte{leaf.Raw, inter.Raw}
			}
			clientOnly, serverOnly := issue(x509.ExtKeyUsageClientAuth), issue(x509.ExtKeyUsageServerAuth)
			roots := []*x509.Certificate{root}

			for _, tc := range []struct {
				name      string
				rawCerts  [][]byte
				keyUsages []x509.ExtKeyUsage
				ok        bool
			}{
				{"client only, nil usages", clientOnly, nil, false},
				{"client only, empty usages", clientOnly, []x509.ExtKeyUsage{}, false},
				{"server only, nil usages", serverOnly, nil, true},
				{"client only, client usage", clientOnly, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, true},
				{"client only, server or client usage", clientOnly, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true},
				{"client only, any usage", clientOnly, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, true},
			} {
				_, err := pkixext.VerifyTLSPeer(tc.rawCerts, pkixext.TLSVerifyOptions{
					Roots: roots, DNSName: "host.org1", KeyUsages: tc.keyUsages,
				})
				if tc.ok {
					require.NoError(t, err, tc.name)
				} else {
					require.ErrorContains(t, err, "key usage", tc.name)
				}
			}
		})
	}
}
