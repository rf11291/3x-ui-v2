package network

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

type certificateSource struct {
	label, certFile, keyFile string
	active                   atomic.Pointer[tls.Certificate]
	mu                       sync.Mutex
	warned                   int
	failed                   bool
}

var certificates sync.Map // keyed by source, isolated for concurrent listeners

func (s *certificateSource) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pair, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		now := time.Now()
		if err == nil && (now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter)) {
			err = errors.New("certificate outside validity period")
		}
	}
	if err != nil {
		if !s.failed {
			logger.Warningf("%s TLS certificate reload failed: %v", s.label, err)
		}
		s.failed = true
		return fmt.Errorf("%s TLS certificate unavailable", s.label)
	}
	old := s.active.Load()
	if old == nil || !old.Leaf.Equal(pair.Leaf) {
		s.warned = 0
		logger.Infof("%s TLS certificate expires %s", s.label, pair.Leaf.NotAfter.UTC())
	}
	// An intermediate CA may rotate even if the leaf is unchanged.
	s.active.Store(&pair)
	s.failed = false
	return nil
}

func (s *certificateSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.active.Load(), nil
}

func (s *certificateSource) warning(now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	pair := s.active.Load()
	if pair == nil {
		return ""
	}
	remaining := pair.Leaf.NotAfter.Sub(now)
	for _, days := range []int{3, 7, 15} {
		if remaining <= time.Duration(days)*24*time.Hour {
			if s.warned != 0 && s.warned <= days {
				return ""
			}
			s.warned = days
			return fmt.Sprintf("%s TLS certificate expires %s", s.label, pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	return ""
}

func CertificateWarnings(now time.Time) []string {
	var warnings []string
	certificates.Range(func(k, _ any) bool {
		if w := k.(*certificateSource).warning(now); w != "" {
			warnings = append(warnings, w)
		}
		return true
	})
	return warnings
}

func RefreshCertificates() error {
	var errs []error
	count := 0
	certificates.Range(func(k, _ any) bool { count++; errs = append(errs, k.(*certificateSource).reload()); return true })
	if count == 0 {
		return errors.New("no active TLS listeners")
	}
	return errors.Join(errs...)
}

// WithTLS validates before serving, then polls paths (including renewed symlinks)
// outside the handshake path. A failed renewal leaves the previous pair live.
func WithTLS(ctx context.Context, l net.Listener, label, cert, key string) (net.Listener, error) {
	if cert == "" && key == "" {
		logger.Info(label, " server running HTTP on ", l.Addr())
		return l, nil
	}
	source := &certificateSource{label: label, certFile: cert, keyFile: key}
	if err := source.reload(); err != nil {
		_ = l.Close()
		return nil, err
	}
	certificates.Store(source, true)
	go func() {
		defer certificates.Delete(source)
		timer := time.NewTicker(time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				_ = source.reload()
			}
		}
	}()
	logger.Info(label, " server running HTTPS on ", l.Addr())
	return tls.NewListener(NewAutoHttpsListener(l), &tls.Config{GetCertificate: source.get, MinVersion: tls.VersionTLS12}), nil
}
