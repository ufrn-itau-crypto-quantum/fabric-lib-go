//go:build tlsext

/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package falcon_test

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/falcon"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext"
	"github.com/hyperledger/fabric-lib-go/bccsp/pkixext/pkixexttest"
	"github.com/hyperledger/fabric-lib-go/bccsp/slhdsa"
	"github.com/stretchr/testify/require"
)

func TestFalconTLSSchemesRegistered(t *testing.T) {
	var codepoints []uint16
	for _, s := range pkixext.TLSSchemes() {
		codepoints = append(codepoints, s.Codepoint)
	}
	for _, ps := range falcon.ParameterSets() {
		require.Contains(t, codepoints, falcon.TLSCodepoint(ps), ps.Name)
	}
}

// falconTLSLeaf issues a Falcon leaf for host under pki and returns it loaded with its key, and
// the PEM certificate and key.
func falconTLSLeaf(t *testing.T, pki *pkixexttest.TLSPKI, host string, ps falcon.ParameterSet) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key := falconKey(t, ps)
	cert, err := pki.IssueLeafFor(host, key.Public())
	require.NoError(t, err)
	keyDER, err := falcon.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPEM := pkixexttest.PEM(cert)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := pkixext.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return pair, certPEM, keyPEM
}

func falconPKI(t *testing.T, ps falcon.ParameterSet) *pkixexttest.TLSPKI {
	t.Helper()
	pki, err := pkixexttest.NewTLSPKIWith("org1", func() (crypto.Signer, error) { return falcon.GenerateKey(ps) })
	require.NoError(t, err)
	return pki
}

// handshake runs a TLS handshake over loopback, writes one byte from the client and reads it on the
// server, and returns the states seen by both sides and their errors.
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, tls.ConnectionState, error, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	type result struct {
		state tls.ConnectionState
		err   error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- result{err: err}
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		srv := tls.Server(conn, server)
		err = srv.Handshake()
		if err == nil {
			_, err = srv.Read(make([]byte, 1))
		}
		done <- result{srv.ConnectionState(), err}
	}()
	conn, clientErr := tls.Dial("tcp", ln.Addr().String(), client)
	var clientState tls.ConnectionState
	if clientErr == nil {
		clientState = conn.ConnectionState()
		_, clientErr = conn.Write([]byte{1})
		defer conn.Close()
	}
	res := <-done
	return clientState, res.state, clientErr, res.err
}

func mutualConfigs(serverCert, clientCert tls.Certificate, anchors []*x509.Certificate, serverMax uint16) (*tls.Config, *tls.Config) {
	server := &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, MaxVersion: serverMax}
	pkixext.ConfigureServerVerification(server, anchors)
	client := &tls.Config{ServerName: "orderer.org1", Certificates: []tls.Certificate{clientCert}}
	pkixext.ConfigureClientVerification(client, anchors)
	return server, client
}

// TestFalconTLSHandshake runs mutual TLS 1.3 with Falcon leaves on both sides under a Falcon CA, so
// that both CertificateVerify messages are Falcon, and checks that TLS 1.2 cannot negotiate it.
func TestFalconTLSHandshake(t *testing.T) {
	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			pki := falconPKI(t, ps)
			anchors := []*x509.Certificate{pki.Root, pki.Intermediate}
			serverCert, _, _ := falconTLSLeaf(t, pki, "orderer.org1", ps)
			clientCert, _, _ := falconTLSLeaf(t, pki, "peer0.org1", ps)

			server, client := mutualConfigs(serverCert, clientCert, anchors, 0)
			clientState, serverState, clientErr, serverErr := handshake(t, server, client)
			require.NoError(t, clientErr)
			require.NoError(t, serverErr)
			require.Equal(t, uint16(tls.VersionTLS13), clientState.Version)
			require.IsType(t, &falcon.PublicKey{}, clientState.PeerCertificates[0].PublicKey, "the client sees the server Falcon key")
			require.IsType(t, &falcon.PublicKey{}, serverState.PeerCertificates[0].PublicKey, "the server sees the client Falcon key")

			server, client = mutualConfigs(serverCert, clientCert, anchors, tls.VersionTLS12)
			_, _, clientErr, _ = handshake(t, server, client)
			require.Error(t, clientErr, "Falcon must not be negotiated in TLS 1.2")
		})
	}
}

// TestFalconTLSLeafUnderOtherChains runs mutual TLS with Falcon leaves under ECDSA and SLH-DSA CAs.
func TestFalconTLSLeafUnderOtherChains(t *testing.T) {
	cases := map[string]func() (crypto.Signer, error){
		"ECDSA":   func() (crypto.Signer, error) { return ecdsaKey(t), nil },
		"SLH-DSA": func() (crypto.Signer, error) { return slhdsa.GenerateKey(slhdsa.SHA2_128f) },
	}
	for name, generate := range cases {
		t.Run(name, func(t *testing.T) {
			pki, err := pkixexttest.NewTLSPKIWith("org1", generate)
			require.NoError(t, err)
			anchors := []*x509.Certificate{pki.Root, pki.Intermediate}
			serverCert, _, _ := falconTLSLeaf(t, pki, "orderer.org1", falcon.FalconPadded512)
			clientCert, _, _ := falconTLSLeaf(t, pki, "peer0.org1", falcon.Falcon1024)

			server, client := mutualConfigs(serverCert, clientCert, anchors, 0)
			clientState, _, clientErr, serverErr := handshake(t, server, client)
			require.NoError(t, clientErr)
			require.NoError(t, serverErr)
			require.Equal(t, uint16(tls.VersionTLS13), clientState.Version)
		})
	}
}

// TestFalconTLSOQSProviderInterop runs mutual TLS 1.3 with Falcon leaves between Go and the OpenSSL
// CLI with oqs-provider, in both roles. It runs only when FALCON_OQSPROVIDER_DIR is set.
func TestFalconTLSOQSProviderInterop(t *testing.T) {
	dir := os.Getenv("FALCON_OQSPROVIDER_DIR")
	if dir == "" {
		t.Skip("FALCON_OQSPROVIDER_DIR is not set")
	}
	if _, err := os.Stat(filepath.Join(dir, "oqsprovider.so")); err != nil {
		t.Skipf("no oqsprovider.so in %s", dir)
	}
	opensslArgs := func(cmd string, args ...string) []string {
		return append([]string{cmd, "-provider-path", dir, "-provider", "default", "-provider", "oqsprovider"}, args...)
	}

	for _, ps := range falcon.ParameterSets() {
		t.Run(ps.Name, func(t *testing.T) {
			tmp := t.TempDir()
			write := func(name string, data []byte) string {
				p := filepath.Join(tmp, name)
				require.NoError(t, os.WriteFile(p, data, 0o600))
				return p
			}
			pki := falconPKI(t, ps)
			anchors := []*x509.Certificate{pki.Root, pki.Intermediate}
			anchorsFile := write("anchors.pem", append(pkixexttest.PEM(pki.Root), pkixexttest.PEM(pki.Intermediate)...))
			goCert, _, _ := falconTLSLeaf(t, pki, "orderer.org1", ps)
			_, sslCertPEM, sslKeyPEM := falconTLSLeaf(t, pki, "orderer.org1", ps)
			sslCert, sslKey := write("ssl-cert.pem", sslCertPEM), write("ssl-key.pem", sslKeyPEM)

			t.Run("Go server, OpenSSL client", func(t *testing.T) {
				server := &tls.Config{Certificates: []tls.Certificate{goCert}, ClientAuth: tls.RequireAndVerifyClientCert}
				pkixext.ConfigureServerVerification(server, anchors)
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer ln.Close()
				done := make(chan error, 1)
				var peer *x509.Certificate
				go func() {
					conn, err := ln.Accept()
					if err != nil {
						done <- err
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(20 * time.Second))
					srv := tls.Server(conn, server)
					if err = srv.Handshake(); err == nil {
						peer = srv.ConnectionState().PeerCertificates[0]
						_, err = srv.Read(make([]byte, 1))
					}
					done <- err
				}()
				cmd := exec.Command("openssl", opensslArgs("s_client", "-tls1_3", "-connect", ln.Addr().String(),
					"-servername", "orderer.org1", "-CAfile", anchorsFile, "-verify_return_error",
					"-cert", sslCert, "-key", sslKey)...)
				cmd.Stdin = strings.NewReader("x\n")
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
				require.Contains(t, string(out), "Verify return code: 0")
				require.NoError(t, <-done)
				require.IsType(t, &falcon.PublicKey{}, peer.PublicKey, "the Go server sees the OpenSSL client Falcon key")
			})

			t.Run("OpenSSL server, Go client", func(t *testing.T) {
				port := freePort(t)
				cmd := exec.Command("openssl", opensslArgs("s_server", "-tls1_3", "-accept", fmt.Sprint(port),
					"-naccept", "1", "-quiet", "-cert", sslCert, "-key", sslKey,
					"-Verify", "2", "-CAfile", anchorsFile, "-verify_return_error")...)
				var serverOut strings.Builder
				cmd.Stdout, cmd.Stderr = &serverOut, &serverOut
				require.NoError(t, cmd.Start())
				defer cmd.Process.Kill()

				client := &tls.Config{ServerName: "orderer.org1", Certificates: []tls.Certificate{goCert}}
				pkixext.ConfigureClientVerification(client, anchors)
				conn, err := dialWhenListening(fmt.Sprintf("127.0.0.1:%d", port), client)
				require.NoError(t, err, "%s", serverOut.String())
				state := conn.ConnectionState()
				_, err = conn.Write([]byte("x\n"))
				require.NoError(t, err)
				conn.Close()
				require.Equal(t, uint16(tls.VersionTLS13), state.Version)
				require.IsType(t, &falcon.PublicKey{}, state.PeerCertificates[0].PublicKey, "the Go client sees the OpenSSL server Falcon key")
				require.NoError(t, cmd.Wait(), "%s", serverOut.String())
			})
		})
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// dialWhenListening retries the TLS dial while the connection is refused, so that the only
// connection the server accepts is the TLS one.
func dialWhenListening(addr string, cfg *tls.Config) (*tls.Conn, error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err == nil || !strings.Contains(err.Error(), "connection refused") || time.Now().After(deadline) {
			return conn, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}
