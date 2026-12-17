package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
)

type acmeUser struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *acmeUser) GetEmail() string                        { return u.Email }
func (u *acmeUser) GetRegistration() *registration.Resource { return u.Registration }
func (u *acmeUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

type IssueResult struct {
	CertPath  string    `json:"cert_path"`
	KeyPath   string    `json:"key_path"`
	ExpiresAt time.Time `json:"expires_at"`
}

// IssueHTTP01 obtains a Let's Encrypt certificate via HTTP-01 webroot and stores fullchain.pem + privkey.pem.
func IssueHTTP01(domain, email, webrootDir, certsBaseDir string) (*IssueResult, error) {
	return IssueHTTP01SAN([]string{domain}, email, webrootDir, certsBaseDir)
}

// IssueHTTP01SAN obtains a Let's Encrypt certificate covering one or more SAN domains via HTTP-01 webroot.
func IssueHTTP01SAN(domains []string, email, webrootDir, certsBaseDir string) (*IssueResult, error) {
	unique := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			unique = append(unique, d)
		}
	}
	if len(unique) == 0 {
		return nil, fmt.Errorf("at least one domain is required for SSL issuance")
	}
	domain := unique[0]

	if webrootDir == "" {
		webrootDir = "/var/www/_acme"
	}
	if certsBaseDir == "" {
		certsBaseDir = "/etc/manekpanel/certs"
	}
	if err := os.MkdirAll(webrootDir, 0o755); err != nil {
		return nil, err
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	user := &acmeUser{Email: email, key: privKey}
	cfg := lego.NewConfig(user)
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("lego client: %w", err)
	}
	prov, err := webroot.NewHTTPProvider(webrootDir)
	if err != nil {
		return nil, fmt.Errorf("webroot provider: %w", err)
	}
	if err := client.Challenge.SetHTTP01Provider(prov); err != nil {
		return nil, err
	}

	reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, fmt.Errorf("acme register: %w", err)
	}
	user.Registration = reg

	certs, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: unique,
		Bundle:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("acme obtain: %w", err)
	}

	destDir := filepath.Join(certsBaseDir, filepath.Base(domain))
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return nil, err
	}
	certPath := filepath.Join(destDir, "fullchain.pem")
	keyPath := filepath.Join(destDir, "privkey.pem")
	if err := os.WriteFile(certPath, certs.Certificate, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, certs.PrivateKey, 0o600); err != nil {
		return nil, err
	}

	exp := time.Now().Add(90 * 24 * time.Hour)
	if block, _ := pem.Decode(certs.Certificate); block != nil {
		if parsed, pErr := x509.ParseCertificate(block.Bytes); pErr == nil {
			exp = parsed.NotAfter
		}
	}
	return &IssueResult{
		CertPath:  certPath,
		KeyPath:   keyPath,
		ExpiresAt: exp,
	}, nil
}
