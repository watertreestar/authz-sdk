// Unified example host. Never use demo credentials or development TLS in production.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/watertreestar/authz-sdk/example/server"
	"github.com/watertreestar/authz-sdk/federation/oidcclient"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	issuer := flag.String("issuer", "https://localhost:8443", "issuer URL")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS key PEM")
	dev := flag.String("dev-cert-dir", "", "generate development-only TLS certificate in this directory")
	flag.Parse()
	if *dev != "" {
		var err error
		*cert, *key, err = developmentTLS(*dev)
		if err != nil {
			log.Fatal(err)
		}
	}
	if *cert == "" || *key == "" {
		log.Fatal("provide -cert/-key or explicit -dev-cert-dir")
	}
	host, err := server.New(*issuer)
	if err != nil {
		log.Fatal(err)
	}
	if upstream := os.Getenv("EXTERNAL_OIDC_ISSUER"); upstream != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		var upstreamHTTP *http.Client
		if caFile := os.Getenv("EXTERNAL_OIDC_CA_FILE"); caFile != "" {
			pemBytes, readErr := os.ReadFile(caFile)
			if readErr != nil {
				log.Fatal(readErr)
			}
			pool, poolErr := x509.SystemCertPool()
			if poolErr != nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				log.Fatal("invalid external OIDC CA file")
			}
			transport := http.DefaultTransport.(*http.Transport).Clone()
			transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			upstreamHTTP = &http.Client{Transport: transport, Timeout: 15 * time.Second}
		}
		err := host.ConfigureExternalOIDC(ctx, oidcclient.Config{HTTPClient: upstreamHTTP, Issuer: upstream, ClientID: os.Getenv("EXTERNAL_OIDC_CLIENT_ID"), ClientSecret: os.Getenv("EXTERNAL_OIDC_CLIENT_SECRET"), RedirectURI: *issuer + "/federation/oidc/callback", Scopes: []string{"profile", "email"}})
		cancel()
		if err != nil {
			log.Fatal(err)
		}
	}
	srv := &http.Server{Addr: *addr, Handler: host, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	log.Printf("example listening on %s", *issuer)
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
func developmentTLS(dir string) (string, string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		return "", "", err
	}
	certPath, keyPath := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return "", "", err
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)}), 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
