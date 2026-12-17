package backup

import (
	"archive/tar"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/scrypt"
)

const (
	magicPlain     = "MPBK1\x01"
	magicEncrypted = "MPBK1\x02"
	saltSize       = 16
	noncePrefixLen = 8
	aeadChunkSize  = 64 * 1024
	scryptN        = 32768
	scryptR        = 8
	scryptP        = 1
)

// DefaultExcludeGlobs keeps massive reproducible caches out of snapshots without losing real site/mail data.
var DefaultExcludeGlobs = []string{
	"**/node_modules",
	"**/wp-content/cache/**",
	"**/wp-content/litespeed/**",
	"**/.cache",
	"/var/www/_acme/**",
	"/var/lib/manekpanel/backup-stage-*",
	"/var/lib/stalwart-mail/.backup-stage-*",
}

// ComponentInfo tracks backup status and byte count per subsystem inside Manifest.
type ComponentInfo struct {
	OK    bool   `json:"ok"`
	Bytes int64  `json:"bytes"`
	Items int    `json:"items"`
	Note  string `json:"note,omitempty"`
}

// WebsiteMeta stores website runtime details for smart cross-server Nginx recompilation on restore.
type WebsiteMeta struct {
	Domain      string `json:"domain"`
	RuntimeType string `json:"runtime_type"`
	PHPVersion  string `json:"php_version,omitempty"`
	DocRoot     string `json:"doc_root"`
}

// SecretEnvelope captures panel encryption/hook identity inside privileged snapshots/capsules
// so restored databases decrypt DKIM keys, relays, and API secrets on a new host seamlessly.
type SecretEnvelope struct {
	MasterKeyHex     string `json:"master_key_hex,omitempty"`
	HookSecret       string `json:"hook_secret,omitempty"`
	StalwartAdminKey string `json:"stalwart_admin_key,omitempty"`
	DBPassword       string `json:"db_password,omitempty"`
}

// Manifest describes every artifact stored in a Restic snapshot or portable .mpbak capsule.
type Manifest struct {
	FormatVersion      string                   `json:"format_version"`
	CreatedAt          time.Time                `json:"created_at"`
	ManekPanelVersion  string                   `json:"manekpanel_version"`
	PanelHostname      string                   `json:"panel_hostname"`
	PanelBrandName     string                   `json:"panel_brand_name"`
	Scope              string                   `json:"scope"`
	StalwartMode       string                   `json:"stalwart_mode,omitempty"`
	PostgresDBs        []string                 `json:"postgres_dbs,omitempty"`
	MariaDBs           []string                 `json:"mariadb_dbs,omitempty"`
	MailDomains        []string                 `json:"mail_domains,omitempty"`
	Websites           []WebsiteMeta            `json:"websites,omitempty"`
	Components         map[string]ComponentInfo `json:"components"`
	FileSHA256         map[string]string        `json:"file_sha256,omitempty"`
	Secrets            *SecretEnvelope          `json:"secrets,omitempty"`
}

// DiskMountInfo describes filesystem capacity on a critical backup or runtime mount.
type DiskMountInfo struct {
	Path       string  `json:"path"`
	TotalBytes uint64  `json:"total_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	UsedPct    float64 `json:"used_pct"`
	Healthy    bool    `json:"healthy"`
}

// MeasureDiskMounts reports free/total bytes across unique filesystem mounts for the given paths.
func MeasureDiskMounts(paths []string, minFreeBytes uint64, minFreePct float64) ([]DiskMountInfo, error) {
	seenDev := map[uint64]bool{}
	var out []DiskMountInfo
	for _, raw := range paths {
		p := filepath.Clean(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		target := p
		for target != "/" {
			if _, err := os.Stat(target); err == nil {
				break
			}
			target = filepath.Dir(target)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(target, &st); err != nil {
			continue
		}
		dev := uint64(st.Dev)
		if seenDev[dev] {
			continue
		}
		seenDev[dev] = true

		var fsStat syscall.Statfs_t
		if err := syscall.Statfs(target, &fsStat); err != nil {
			return nil, fmt.Errorf("statfs %s: %w", p, err)
		}
		total := fsStat.Blocks * uint64(fsStat.Bsize)
		avail := fsStat.Bavail * uint64(fsStat.Bsize)
		usedPct := 0.0
		freePct := 100.0
		if total > 0 {
			usedPct = float64(total-avail) * 100.0 / float64(total)
			freePct = float64(avail) * 100.0 / float64(total)
		}
		healthy := avail >= minFreeBytes && freePct >= minFreePct
		out = append(out, DiskMountInfo{
			Path:       p,
			TotalBytes: total,
			FreeBytes:  avail,
			UsedPct:    usedPct,
			Healthy:    healthy,
		})
	}
	return out, nil
}

// CheckDiskHeadroom refuses to start heavy backups/restores if any target mount is near full.
func CheckDiskHeadroom(paths []string, minFreeBytes uint64, minFreePct float64) ([]DiskMountInfo, error) {
	mounts, err := MeasureDiskMounts(paths, minFreeBytes, minFreePct)
	if err != nil {
		return nil, err
	}
	for _, m := range mounts {
		if !m.Healthy {
			return mounts, fmt.Errorf(
				"insufficient free disk space on %s (free=%d MiB, %.1f%% used; need at least %d MiB and %.0f%% free)",
				m.Path, m.FreeBytes/(1024*1024), m.UsedPct, minFreeBytes/(1024*1024), minFreePct,
			)
		}
	}
	return mounts, nil
}

// SanitizeExcludeGlobs cleans comma/newline separated user exclude globs and rejects flag injections.
func SanitizeExcludeGlobs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		g := strings.TrimSpace(p)
		if g == "" {
			continue
		}
		if strings.HasPrefix(g, "-") || strings.ContainsAny(g, "\r\n\x00") {
			return nil, fmt.Errorf("invalid exclude glob %q", g)
		}
		out = append(out, g)
	}
	return out, nil
}

// SafeRelPath ensures an archive entry path stays strictly relative without traversal.
func SafeRelPath(name string) (string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("archive entry contains null byte")
	}
	clean := filepath.ToSlash(filepath.Clean(strings.TrimPrefix(name, "/")))
	if clean == "" || clean == "." {
		return "", fmt.Errorf("empty archive path %q", name)
	}
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("archive path traversal %q", name)
	}
	return clean, nil
}

// WriteCapsule archives srcDir + Manifest into dst (optional passphrase enables chunked AES-256-GCM encryption).
func WriteCapsule(dst io.Writer, srcDir string, m Manifest, passphrase string) (int64, error) {
	if strings.TrimSpace(m.FormatVersion) == "" {
		m.FormatVersion = "1"
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	if m.FileSHA256 == nil {
		m.FileSHA256 = map[string]string{}
	}

	// Collect regular files and compute SHA256 hashes upfront so manifest.json is written first.
	type fileEntry struct {
		abs  string
		rel  string
		info fs.FileInfo
	}
	var entries []fileEntry
	err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == srcDir {
			return nil
		}
		rel, rErr := filepath.Rel(srcDir, p)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "manifest.json" {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			// Preserve symlinks without dereferencing targets outside srcDir.
			info, sErr := os.Lstat(p)
			if sErr != nil {
				return sErr
			}
			entries = append(entries, fileEntry{abs: p, rel: relSlash, info: info})
			return nil
		}
		info, sErr := d.Info()
		if sErr != nil {
			return sErr
		}
		if info.Mode().IsRegular() {
			sum, hErr := hashFileSHA256(p)
			if hErr != nil {
				return hErr
			}
			m.FileSHA256[relSlash] = sum
		}
		entries = append(entries, fileEntry{abs: p, rel: relSlash, info: info})
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("walk stage: %w", err)
	}

	cw := &countWriter{w: dst}
	var streamOut io.Writer = cw
	var encCloser io.Closer

	if passphrase != "" {
		ew, err := newEncryptedChunkWriter(cw, passphrase)
		if err != nil {
			return 0, err
		}
		streamOut = ew
		encCloser = ew
	} else {
		if _, err := cw.Write([]byte(magicPlain)); err != nil {
			return 0, err
		}
	}

	zw, err := zstd.NewWriter(streamOut, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(zw)

	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return 0, err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:    "manifest.json",
		Mode:    0o600,
		Size:    int64(len(manifestBytes)),
		ModTime: m.CreatedAt,
	}); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return 0, err
	}
	if _, err := tw.Write(manifestBytes); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		return 0, err
	}

	for _, e := range entries {
		var linkTarget string
		if e.info.Mode()&os.ModeSymlink != 0 {
			lt, lErr := os.Readlink(e.abs)
			if lErr != nil {
				_ = tw.Close()
				_ = zw.Close()
				return 0, lErr
			}
			linkTarget = lt
		}
		hdr, hErr := tar.FileInfoHeader(e.info, linkTarget)
		if hErr != nil {
			_ = tw.Close()
			_ = zw.Close()
			return 0, hErr
		}
		hdr.Name = e.rel
		// Never leak numeric UID/GID from old server onto a different VPS.
		hdr.Uid = 0
		hdr.Gid = 0
		hdr.Uname = ""
		hdr.Gname = ""
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return 0, err
		}
		if e.info.Mode().IsRegular() {
			f, oErr := os.Open(e.abs)
			if oErr != nil {
				_ = tw.Close()
				_ = zw.Close()
				return 0, oErr
			}
			_, cpErr := io.Copy(tw, f)
			_ = f.Close()
			if cpErr != nil {
				_ = tw.Close()
				_ = zw.Close()
				return 0, cpErr
			}
		}
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	if encCloser != nil {
		if err := encCloser.Close(); err != nil {
			return 0, err
		}
	}
	return cw.n, nil
}

// ReadCapsule extracts and verifies a .mpbak capsule into dstDir and returns the parsed Manifest.
func ReadCapsule(src io.Reader, dstDir, passphrase string) (*Manifest, error) {
	magicBuf := make([]byte, len(magicPlain))
	if _, err := io.ReadFull(src, magicBuf); err != nil {
		return nil, fmt.Errorf("read capsule header: %w", err)
	}
	var zstdInput io.Reader
	switch string(magicBuf) {
	case magicPlain:
		zstdInput = src
	case magicEncrypted:
		if passphrase == "" {
			return nil, errors.New("capsule is encrypted — passphrase is required")
		}
		dr, err := newEncryptedChunkReader(src, passphrase)
		if err != nil {
			return nil, err
		}
		zstdInput = dr
	default:
		return nil, fmt.Errorf("invalid capsule header %q (not a ManekPanel .mpbak file)", string(magicBuf))
	}

	zr, err := zstd.NewReader(zstdInput)
	if err != nil {
		return nil, fmt.Errorf("zstd init: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	var manifest *Manifest
	seenSHA := map[string]string{}

	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return nil, err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return nil, err
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read capsule archive: %w", err)
		}
		rel, err := SafeRelPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if rel == "manifest.json" {
			raw, rErr := io.ReadAll(io.LimitReader(tr, 8*1024*1024))
			if rErr != nil {
				return nil, fmt.Errorf("read manifest.json: %w", rErr)
			}
			var m Manifest
			if jErr := json.Unmarshal(raw, &m); jErr != nil {
				return nil, fmt.Errorf("parse manifest.json: %w", jErr)
			}
			manifest = &m
			continue
		}

		outPath := filepath.Join(absDst, filepath.FromSlash(rel))
		if outPath != absDst && !strings.HasPrefix(outPath, absDst+string(filepath.Separator)) {
			return nil, fmt.Errorf("invalid extraction path %q", rel)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(outPath, fs.FileMode(hdr.Mode)&0o777); err != nil {
				return nil, err
			}
		case tar.TypeSymlink:
			cleanTarget := filepath.Clean(hdr.Linkname)
			if filepath.IsAbs(cleanTarget) || strings.HasPrefix(cleanTarget, "..") {
				return nil, fmt.Errorf("unsafe symlink target %q -> %q", rel, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return nil, err
			}
			_ = os.Remove(outPath)
			if err := os.Symlink(cleanTarget, outPath); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return nil, err
			}
			f, oErr := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(hdr.Mode)&0o777)
			if oErr != nil {
				return nil, oErr
			}
			h := sha256.New()
			mw := io.MultiWriter(f, h)
			_, cpErr := io.Copy(mw, tr)
			_ = f.Close()
			if cpErr != nil {
				return nil, fmt.Errorf("extract %s: %w", rel, cpErr)
			}
			seenSHA[rel] = hex.EncodeToString(h.Sum(nil))
		}
	}

	if manifest == nil {
		return nil, errors.New("capsule missing manifest.json")
	}
	for rel, expected := range manifest.FileSHA256 {
		got, ok := seenSHA[rel]
		if !ok {
			return nil, fmt.Errorf("capsule verification failed: missing file %s", rel)
		}
		if got != expected {
			return nil, fmt.Errorf("capsule checksum mismatch on %s", rel)
		}
	}
	return manifest, nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type encryptedChunkWriter struct {
	dst         io.Writer
	aead        cipher.AEAD
	noncePrefix [noncePrefixLen]byte
	buf         []byte
	chunkIdx    uint32
	closed      bool
}

func newEncryptedChunkWriter(dst io.Writer, passphrase string) (*encryptedChunkWriter, error) {
	if _, err := dst.Write([]byte(magicEncrypted)); err != nil {
		return nil, err
	}
	var salt [saltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	var noncePrefix [noncePrefixLen]byte
	if _, err := rand.Read(noncePrefix[:]); err != nil {
		return nil, err
	}
	key, err := scrypt.Key([]byte(passphrase), salt[:], scryptN, scryptR, scryptP, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if _, err := dst.Write(salt[:]); err != nil {
		return nil, err
	}
	if _, err := dst.Write(noncePrefix[:]); err != nil {
		return nil, err
	}
	return &encryptedChunkWriter{
		dst:         dst,
		aead:        aead,
		noncePrefix: noncePrefix,
		buf:         make([]byte, 0, aeadChunkSize),
	}, nil
}

func (w *encryptedChunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		space := aeadChunkSize - len(w.buf)
		take := len(p)
		if take > space {
			take = space
		}
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		if len(w.buf) == aeadChunkSize {
			if err := w.flushChunk(false); err != nil {
				return total - len(p), err
			}
		}
	}
	return total, nil
}

func (w *encryptedChunkWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushChunk(true)
}

func (w *encryptedChunkWriter) flushChunk(isFinal bool) error {
	var nonce [12]byte
	copy(nonce[:noncePrefixLen], w.noncePrefix[:])
	binary.BigEndian.PutUint32(nonce[noncePrefixLen:], w.chunkIdx)
	var aad [5]byte
	binary.BigEndian.PutUint32(aad[:4], w.chunkIdx)
	if isFinal {
		aad[4] = 1
	}
	ct := w.aead.Seal(nil, nonce[:], w.buf, aad[:])
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(ct)))
	hdr[4] = aad[4]
	if _, err := w.dst.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.dst.Write(ct); err != nil {
		return err
	}
	w.buf = w.buf[:0]
	w.chunkIdx++
	return nil
}

type encryptedChunkReader struct {
	src         io.Reader
	aead        cipher.AEAD
	noncePrefix [noncePrefixLen]byte
	plain       []byte
	chunkIdx    uint32
	done        bool
}

func newEncryptedChunkReader(src io.Reader, passphrase string) (*encryptedChunkReader, error) {
	var salt [saltSize]byte
	if _, err := io.ReadFull(src, salt[:]); err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}
	var noncePrefix [noncePrefixLen]byte
	if _, err := io.ReadFull(src, noncePrefix[:]); err != nil {
		return nil, fmt.Errorf("read nonce prefix: %w", err)
	}
	key, err := scrypt.Key([]byte(passphrase), salt[:], scryptN, scryptR, scryptP, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &encryptedChunkReader{
		src:         src,
		aead:        aead,
		noncePrefix: noncePrefix,
	}, nil
}

func (r *encryptedChunkReader) Read(p []byte) (int, error) {
	for len(r.plain) == 0 {
		if r.done {
			return 0, io.EOF
		}
		var hdr [5]byte
		if _, err := io.ReadFull(r.src, hdr[:]); err != nil {
			if err == io.EOF {
				return 0, errors.New("unexpected truncated encrypted capsule (missing final chunk)")
			}
			return 0, err
		}
		ctLen := binary.BigEndian.Uint32(hdr[:4])
		if ctLen > aeadChunkSize+64 {
			return 0, fmt.Errorf("corrupt capsule chunk length %d", ctLen)
		}
		ct := make([]byte, ctLen)
		if _, err := io.ReadFull(r.src, ct); err != nil {
			return 0, fmt.Errorf("truncated capsule chunk payload: %w", err)
		}
		var nonce [12]byte
		copy(nonce[:noncePrefixLen], r.noncePrefix[:])
		binary.BigEndian.PutUint32(nonce[noncePrefixLen:], r.chunkIdx)
		var aad [5]byte
		binary.BigEndian.PutUint32(aad[:4], r.chunkIdx)
		aad[4] = hdr[4]
		pt, err := r.aead.Open(nil, nonce[:], ct, aad[:])
		if err != nil {
			return 0, errors.New("capsule decryption failed (wrong passphrase or corrupted file)")
		}
		r.plain = pt
		r.chunkIdx++
		if hdr[4] == 1 {
			r.done = true
		}
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}
