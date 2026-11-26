package server_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	host "github.com/watertreestar/authz-sdk/example/server"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRealMTLSHandshakeAndRevocation(t *testing.T) {
	caKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test client CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	caDER, e := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	clientKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	clientTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "worker"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	clientDER, e := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	srv := httptest.NewUnstartedServer(nil)
	h, e := host.New("https://" + srv.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	srv.Config.Handler = h
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	srv.StartTLS()
	defer srv.Close()
	admin := srv.Client()
	register := func(enabled bool) {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"Certificate": clientDER, "Enabled": enabled})
		r, _ := http.NewRequest("POST", srv.URL+"/admin/certificates", bytes.NewReader(data))
		r.SetBasicAuth("admin", "admin-password")
		res, e := admin.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		decode(t, res, nil, 200)
	}
	register(true)
	transport := admin.Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}}
	client := &http.Client{Transport: transport}
	defer transport.CloseIdleConnections()
	call := func(c *http.Client, bearer bool, want int) {
		t.Helper()
		r, _ := http.NewRequest("GET", srv.URL+"/mtls/jobs", nil)
		if bearer {
			r.Header.Set("Authorization", "Bearer demo-conflicting-user")
		}
		res, e := c.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		decode(t, res, nil, want)
	}
	call(client, false, 200)
	call(admin, false, 401)
	call(client, true, 401)
	register(false)
	call(client, false, 401)
	// A certificate not signed by the configured client CA is rejected by TLS,
	// before any SDK authentication handler can be reached.
	wrongDER, e := x509.CreateCertificate(rand.Reader, clientTemplate, clientTemplate, &clientKey.PublicKey, clientKey)
	if e != nil {
		t.Fatal(e)
	}
	badTransport := transport.Clone()
	badTransport.TLSClientConfig = transport.TLSClientConfig.Clone()
	badTransport.TLSClientConfig.Certificates = nil
	badTransport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{wrongDER}, PrivateKey: clientKey}, nil
	}
	defer badTransport.CloseIdleConnections()
	if res, e := (&http.Client{Transport: badTransport}).Get(srv.URL + "/mtls/jobs"); e == nil {
		res.Body.Close()
		t.Fatal("untrusted certificate handshake accepted")
	}
}
