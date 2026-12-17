package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/rahulmanek/manekpanel/internal/auth"
	"github.com/rahulmanek/manekpanel/internal/config"
	"github.com/rahulmanek/manekpanel/internal/db"
	"golang.org/x/crypto/ssh"
)

func main() {
	cfg := config.LoadFromEnvFile("/etc/manekpanel/sftp.env")
	listenAddr := os.Getenv("PANEL_SFTP_ADDR")
	if listenAddr == "" {
		listenAddr = "0.0.0.0:2022"
	}
	hostKeyPath := os.Getenv("PANEL_SFTP_HOST_KEY")
	if hostKeyPath == "" {
		hostKeyPath = "/var/lib/manekpanel-sftp/sftp_host_ed25519"
	}

	ctx := context.Background()
	store, err := db.Open(ctx, cfg.DatabaseURL, nil, cfg.QuarantineDir)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer store.Close()

	signer, err := loadOrCreateHostKey(hostKeyPath)
	if err != nil {
		log.Fatalf("host key: %v", err)
	}

	sshCfg := &ssh.ServerConfig{
		MaxAuthTries: 6,
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			acct, err := store.Q.GetSFTPAccountByUsername(context.Background(), conn.User())
			if err != nil || !auth.VerifyPassword(acct.PasswordHash, string(pass)) {
				return nil, errors.New("invalid credentials")
			}
			safeRoot, rErr := validateSFTPRoot(acct.HomeDir)
			if rErr != nil {
				return nil, rErr
			}
			ro := "0"
			if acct.ReadOnly {
				ro = "1"
			}
			return &ssh.Permissions{
				Extensions: map[string]string{
					"home_dir":  safeRoot,
					"read_only": ro,
				},
			}, nil
		},
	}
	sshCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", listenAddr, err)
	}
	log.Printf("manekpanel-sftp listening on %s", listenAddr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleConn(conn, sshCfg)
	}
}

func handleConn(rawConn net.Conn, sshCfg *ssh.ServerConfig) {
	sconn, chans, reqs, err := ssh.NewServerConn(rawConn, sshCfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)

	homeDir := sconn.Permissions.Extensions["home_dir"]
	readOnly := sconn.Permissions.Extensions["read_only"] == "1"
	_ = os.MkdirAll(homeDir, 0o755)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func(in <-chan *ssh.Request) {
			for req := range in {
				ok := req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp"
				_ = req.Reply(ok, nil)
			}
		}(requests)

		root := &jailedFS{root: filepath.Clean(homeDir), readOnly: readOnly}
		srv := sftp.NewRequestServer(ch, sftp.Handlers{
			FileGet:  root,
			FilePut:  root,
			FileCmd:  root,
			FileList: root,
		})
		if err := srv.Serve(); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("sftp serve err: %v", err)
		}
		_ = srv.Close()
	}
}

type jailedFS struct {
	root     string
	readOnly bool
}

func validateSFTPRoot(home string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(home))
	if cleaned != "/var/www" && !strings.HasPrefix(cleaned, "/var/www/") {
		return "", fmt.Errorf("sftp home_dir %q must be inside /var/www/", home)
	}
	return cleaned, nil
}

func (j *jailedFS) resolve(p string) (string, error) {
	absRoot, err := filepath.Abs(j.root)
	if err != nil {
		return "", os.ErrPermission
	}
	if realRoot, symErr := filepath.EvalSymlinks(absRoot); symErr == nil {
		absRoot = realRoot
	}
	rel := strings.TrimPrefix(filepath.Clean("/"+p), "/")
	full := filepath.Join(absRoot, rel)
	relCheck, err := filepath.Rel(absRoot, full)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", os.ErrPermission
	}

	check := full
	for {
		if _, lErr := os.Lstat(check); lErr == nil {
			resolved, symErr := filepath.EvalSymlinks(check)
			if symErr != nil {
				return "", os.ErrPermission
			}
			rRel, rErr := filepath.Rel(absRoot, resolved)
			if rErr != nil || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
				return "", os.ErrPermission
			}
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
	}
	return full, nil
}

func (j *jailedFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	p, err := j.resolve(r.Filepath)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

func (j *jailedFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if j.readOnly {
		return nil, os.ErrPermission
	}
	p, err := j.resolve(r.Filepath)
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
}

func (j *jailedFS) Filecmd(r *sftp.Request) error {
	if j.readOnly {
		return os.ErrPermission
	}
	p, err := j.resolve(r.Filepath)
	if err != nil {
		return err
	}
	switch r.Method {
	case "Remove":
		return os.Remove(p)
	case "Rmdir":
		return os.RemoveAll(p)
	case "Mkdir":
		return os.MkdirAll(p, 0o755)
	case "Rename":
		t, err := j.resolve(r.Target)
		if err != nil {
			return err
		}
		return os.Rename(p, t)
	default:
		return nil
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	if offset >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(ls, l[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

func (j *jailedFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	p, err := j.resolve(r.Filepath)
	if err != nil {
		return nil, err
	}
	switch r.Method {
	case "List":
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		infos := make([]os.FileInfo, 0, len(entries))
		for _, e := range entries {
			if info, iErr := e.Info(); iErr == nil {
				infos = append(infos, info)
			}
		}
		return listerAt(infos), nil
	case "Stat":
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		return listerAt{info}, nil
	default:
		return nil, errors.New("unsupported")
	}
}

func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if raw, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o750)
	_ = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	return ssh.NewSignerFromKey(priv)
}

var _ = time.Second
