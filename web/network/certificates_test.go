package network

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func createPair(t *testing.T, dir string, serial int64) (string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(14 * 24 * time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, kind string, data []byte) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	return write("cert", "CERTIFICATE", der), write("key", "PRIVATE KEY", pk)
}

func TestCertificateRotation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XUI_LOG_FOLDER", dir)
	logger.InitLogger(logging.ERROR)
	cert, key := createPair(t, dir, 1)
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := WithTLS(ctx, listen(), "broken", cert, ""); err == nil {
		t.Fatal("missing key allowed HTTP fallback")
	}
	l, err := WithTLS(ctx, listen(), "panel", cert, key)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = conn.Write([]byte{42}); _, _ = conn.Read(make([]byte, 1)) }()
		}
	}()
	dial := func(want int64) net.Conn {
		c, e := tls.Dial("tcp", l.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if e != nil {
			t.Fatal(e)
		}
		if c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() != want {
			t.Fatal("wrong certificate")
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	original := dial(1)
	if len(CertificateWarnings(time.Now())) != 1 || len(CertificateWarnings(time.Now())) != 0 {
		t.Fatal("expiry notification not deduplicated")
	}
	if err := os.WriteFile(key, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if RefreshCertificates() == nil {
		t.Fatal("accepted incomplete pair")
	}
	dial(1)
	createPair(t, dir, 2)
	if err := RefreshCertificates(); err != nil {
		t.Fatal(err)
	}
	dial(2)
	if _, err := original.Write([]byte{1}); err != nil {
		t.Fatal("existing TLS session lost")
	}
}
