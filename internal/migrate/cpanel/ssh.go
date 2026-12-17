package cpanel

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// SSHClient wraps an active SSH + SFTP connection to a source cPanel/Maildir VPS.
type SSHClient struct {
	Client *ssh.Client
	SFTP   *sftp.Client
}

// ConnectSSH establishes an authenticated SSH and SFTP connection to the source cPanel server.
func ConnectSSH(ctx context.Context, cfg SourceConnConfig) (*SSHClient, error) {
	port := cfg.Port
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(cfg.User)
	if user == "" {
		user = "root"
	}

	var authMethods []ssh.AuthMethod
	authType := strings.ToLower(strings.TrimSpace(cfg.AuthType))
	switch authType {
	case "key":
		var signer ssh.Signer
		var err error
		if strings.TrimSpace(cfg.Passphrase) != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cfg.Secret), []byte(strings.TrimRight(cfg.Passphrase, "\r\n")))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.Secret))
		}
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	default:
		secret := strings.TrimRight(cfg.Secret, "\r\n")
		if secret == "" {
			return nil, fmt.Errorf("SSH password is empty")
		}
		authMethods = append(authMethods, ssh.Password(secret))
	}

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Explicit user-entered host during transient migration
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), fmt.Sprintf("%d", port))
	d := net.Dialer{Timeout: 15 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial source SSH %s: %w", addr, err)
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("wrong SSH password or invalid key for %s@%s — please check your credentials and try again", user, addr)
		}
		return nil, fmt.Errorf("SSH handshake %s: %w", addr, err)
	}
	sshCli := ssh.NewClient(c, chans, reqs)

	sftpCli, err := sftp.NewClient(sshCli, sftp.UseConcurrentReads(true))
	if err != nil {
		_ = sshCli.Close()
		return nil, fmt.Errorf("open SFTP subsystem: %w", err)
	}

	return &SSHClient{Client: sshCli, SFTP: sftpCli}, nil
}

// Close closes the SFTP and SSH connections.
func (s *SSHClient) Close() {
	if s == nil {
		return
	}
	if s.SFTP != nil {
		_ = s.SFTP.Close()
	}
	if s.Client != nil {
		_ = s.Client.Close()
	}
}

// ReadFile reads a bounded remote text/config file via SFTP.
func (s *SSHClient) ReadFile(remotePath string, maxBytes int64) ([]byte, error) {
	f, err := s.SFTP.Open(remotePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = 32 * 1024 * 1024
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// RunCommand executes a single read-only command over SSH (used for metadata checks and optional MySQL Roundcube read).
func (s *SSHClient) RunCommand(ctx context.Context, cmd string) (stdout, stderr string, err error) {
	sess, err := s.Client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return "", "", ctx.Err()
	case runErr := <-done:
		return outBuf.String(), errBuf.String(), runErr
	}
}

func decodeBase64Flex(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}
