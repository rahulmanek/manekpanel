package host

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ManagedDropInName sorts before 50-cloud-init.conf so Ubuntu/Debian drop-in overrides never re-enable passwords silently.
const ManagedDropInName = "00-manekpanel-security.conf"

// SSHPolicy models the OpenSSH server security configuration managed from Server Settings.
type SSHPolicy struct {
	Port                   int    `json:"port"`
	PasswordAuthentication bool   `json:"password_authentication"`
	PubkeyAuthentication   bool   `json:"pubkey_authentication"`
	PermitRootLogin        string `json:"permit_root_login"` // yes | prohibit-password | no
	MaxAuthTries           int    `json:"max_auth_tries"`
	LoginGraceTimeSec      int    `json:"login_grace_time_sec"`
	X11Forwarding          bool   `json:"x11_forwarding"`
	AllowTcpForwarding     bool   `json:"allow_tcp_forwarding"`
}

// EffectiveSSHDState captures the live evaluated OpenSSH config from `sshd -T`.
type EffectiveSSHDState struct {
	Policy                SSHPolicy
	KbdInteractiveEnabled bool
	ListeningPorts        []int
}

// SSHKeyInfo describes one parsed OpenSSH public key in authorized_keys.
type SSHKeyInfo struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
	Bits        int    `json:"bits"`
	Comment     string `json:"comment"`
	PublicKey   string `json:"public_key"`
	Preview     string `json:"preview"`
	Weak        bool   `json:"weak"`
}

// SysctlHardening models safe kernel network and local-leak protections.
type SysctlHardening struct {
	Syncookies         bool `json:"syncookies"`
	DisableRedirects   bool `json:"disable_redirects"`
	ReversePathFilter  bool `json:"reverse_path_filter"`
	RestrictKernelLogs bool `json:"restrict_kernel_logs"`
}

var reservedHostPorts = map[int]string{
	25:   "SMTP Mail",
	80:   "HTTP Web",
	443:  "HTTPS Web",
	465:  "SMTPS Mail",
	587:  "Mail Submission",
	993:  "IMAPS Mail",
	995:  "POP3S Mail",
	2022: "ManekPanel SFTP",
	3306: "MariaDB",
	4190: "ManageSieve",
	5432: "PostgreSQL",
	8080: "ManekPanel API",
	8085: "Stalwart Admin",
}

// ValidateSSHPolicy verifies port, bounds, and anti-lockout invariants before touching sshd_config.
func ValidateSSHPolicy(p SSHPolicy, keyCount int) error {
	if p.Port != 22 && (p.Port < 1024 || p.Port > 65535) {
		return fmt.Errorf("SSH port must be 22 or between 1024 and 65535 (got %d)", p.Port)
	}
	if svc, conflict := reservedHostPorts[p.Port]; conflict {
		return fmt.Errorf("SSH port %d conflicts with reserved service (%s)", p.Port, svc)
	}
	switch p.PermitRootLogin {
	case "yes", "prohibit-password", "no":
	default:
		return fmt.Errorf("invalid permit_root_login %q (expected yes, prohibit-password, or no)", p.PermitRootLogin)
	}
	if p.MaxAuthTries < 1 || p.MaxAuthTries > 10 {
		return fmt.Errorf("max_auth_tries must be between 1 and 10")
	}
	if p.LoginGraceTimeSec < 15 || p.LoginGraceTimeSec > 300 {
		return fmt.Errorf("login_grace_time_sec must be between 15 and 300 seconds")
	}
	if !p.PasswordAuthentication && !p.PubkeyAuthentication {
		return fmt.Errorf("cannot disable both password authentication and public key authentication")
	}
	if !p.PasswordAuthentication && keyCount < 1 && p.PermitRootLogin != "no" {
		return fmt.Errorf("anti-lockout guard: add at least 1 SSH public key before disabling password authentication")
	}
	if p.PermitRootLogin == "prohibit-password" && keyCount < 1 && !p.PasswordAuthentication {
		return fmt.Errorf("anti-lockout guard: add at least 1 SSH public key before disabling password authentication")
	}
	return nil
}

// RenderSSHDropInConfig formats the managed OpenSSH drop-in configuration deterministically.
func RenderSSHDropInConfig(p SSHPolicy, useKbdInteractive bool) string {
	yesNo := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	kbdDirective := "ChallengeResponseAuthentication"
	if useKbdInteractive {
		kbdDirective = "KbdInteractiveAuthentication"
	}
	var b strings.Builder
	b.WriteString("# Managed by ManekPanel — SSH & Host Security\n")
	b.WriteString("# Placed at 00-* to win OpenSSH first-match-wins precedence over 50-cloud-init.conf.\n")
	b.WriteString(fmt.Sprintf("Port %d\n", p.Port))
	b.WriteString(fmt.Sprintf("PermitRootLogin %s\n", p.PermitRootLogin))
	b.WriteString(fmt.Sprintf("PasswordAuthentication %s\n", yesNo(p.PasswordAuthentication)))
	b.WriteString(fmt.Sprintf("%s %s\n", kbdDirective, yesNo(p.PasswordAuthentication)))
	b.WriteString(fmt.Sprintf("PubkeyAuthentication %s\n", yesNo(p.PubkeyAuthentication)))
	b.WriteString(fmt.Sprintf("MaxAuthTries %d\n", p.MaxAuthTries))
	b.WriteString(fmt.Sprintf("LoginGraceTime %d\n", p.LoginGraceTimeSec))
	b.WriteString(fmt.Sprintf("X11Forwarding %s\n", yesNo(p.X11Forwarding)))
	b.WriteString(fmt.Sprintf("AllowTcpForwarding %s\n", yesNo(p.AllowTcpForwarding)))
	b.WriteString("StrictModes yes\n")
	return b.String()
}

// ParseEffectiveSSHDConfig parses the output of `sshd -T` into typed host SSH policy state.
func ParseEffectiveSSHDConfig(sshdTOutput string) EffectiveSSHDState {
	state := EffectiveSSHDState{
		Policy: SSHPolicy{
			Port:                   22,
			PasswordAuthentication: true,
			PubkeyAuthentication:   true,
			PermitRootLogin:        "prohibit-password",
			MaxAuthTries:           6,
			LoginGraceTimeSec:      120,
			X11Forwarding:          false,
			AllowTcpForwarding:     true,
		},
	}
	for _, line := range strings.Split(sshdTOutput, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.ToLower(fields[1])
		switch key {
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				seen := false
				for _, existing := range state.ListeningPorts {
					if existing == p {
						seen = true
						break
					}
				}
				if !seen {
					state.ListeningPorts = append(state.ListeningPorts, p)
				}
				if state.Policy.Port == 22 && len(state.ListeningPorts) == 1 {
					state.Policy.Port = p
				}
			}
		case "passwordauthentication":
			state.Policy.PasswordAuthentication = val == "yes"
		case "kbdinteractiveauthentication", "challengeresponseauthentication":
			state.KbdInteractiveEnabled = val == "yes"
		case "pubkeyauthentication":
			state.Policy.PubkeyAuthentication = val == "yes"
		case "permitrootlogin":
			switch val {
			case "yes":
				state.Policy.PermitRootLogin = "yes"
			case "no":
				state.Policy.PermitRootLogin = "no"
			default:
				state.Policy.PermitRootLogin = "prohibit-password"
			}
		case "maxauthtries":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				state.Policy.MaxAuthTries = n
			}
		case "logingracetime":
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				state.Policy.LoginGraceTimeSec = n
			}
		case "x11forwarding":
			state.Policy.X11Forwarding = val == "yes"
		case "allowtcpforwarding":
			state.Policy.AllowTcpForwarding = val != "no"
		}
	}
	return state
}

// VerifyEffectivePolicyApplied confirms `sshd -T` actually enforced the requested directives
// (catching cases where an uncommented line earlier in /etc/ssh/sshd_config shadowed drop-ins).
func VerifyEffectivePolicyApplied(req SSHPolicy, eff EffectiveSSHDState) error {
	if eff.Policy.PasswordAuthentication != req.PasswordAuthentication {
		return fmt.Errorf("PasswordAuthentication remained %v in `sshd -T` (likely shadowed earlier in /etc/ssh/sshd_config before Include)", eff.Policy.PasswordAuthentication)
	}
	if !req.PasswordAuthentication && eff.KbdInteractiveEnabled {
		return fmt.Errorf("KbdInteractiveAuthentication remained enabled in `sshd -T` (likely shadowed earlier in /etc/ssh/sshd_config)")
	}
	if eff.Policy.PubkeyAuthentication != req.PubkeyAuthentication {
		return fmt.Errorf("PubkeyAuthentication remained %v in `sshd -T` (likely shadowed earlier in /etc/ssh/sshd_config)", eff.Policy.PubkeyAuthentication)
	}
	if eff.Policy.PermitRootLogin != req.PermitRootLogin {
		return fmt.Errorf("PermitRootLogin remained %q in `sshd -T` (likely shadowed earlier in /etc/ssh/sshd_config)", eff.Policy.PermitRootLogin)
	}
	return nil
}

// DetectDropInOverrides inspects other files in /etc/ssh/sshd_config.d/ for directives
// managed by ManekPanel so operators know when cloud-init or vendor files exist.
func DetectDropInOverrides(files map[string]string) (overridden []string, higherPriority []string) {
	managedDirectives := []string{
		"passwordauthentication",
		"kbdinteractiveauthentication",
		"challengeresponseauthentication",
		"permitrootlogin",
		"pubkeyauthentication",
		"port",
	}
	for name, body := range files {
		if name == ManagedDropInName || !strings.HasSuffix(name, ".conf") {
			continue
		}
		found := false
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) == 0 {
				continue
			}
			k := strings.ToLower(fields[0])
			for _, d := range managedDirectives {
				if k == d {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if found {
			overridden = append(overridden, name)
			if name < ManagedDropInName {
				higherPriority = append(higherPriority, name)
			}
		}
	}
	sort.Strings(overridden)
	sort.Strings(higherPriority)
	return overridden, higherPriority
}

func sanitizeKeyComment(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r == '\r' || r == '\n' || r == '\x00' || r < 32 {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= 120 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func keyBitLength(pub ssh.PublicKey) int {
	switch pub.Type() {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return 256
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return 256
	case "ecdsa-sha2-nistp384":
		return 384
	case "ecdsa-sha2-nistp521":
		return 521
	}
	if cp, ok := pub.(ssh.CryptoPublicKey); ok {
		if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok {
			return rk.N.BitLen()
		}
	}
	return 0
}

func formatKeyPreview(canonical string) string {
	parts := strings.Fields(canonical)
	if len(parts) < 2 {
		return canonical
	}
	blob := parts[1]
	if len(blob) > 34 {
		blob = blob[:18] + "..." + blob[len(blob)-12:]
	}
	return parts[0] + " " + blob
}

// ParseAndNormalizePublicKey strictly parses a single OpenSSH public key line,
// rejecting private keys, multi-line pastes, and authorized_keys command/env option prefixes.
func ParseAndNormalizePublicKey(raw string, customComment string) (SSHKeyInfo, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SSHKeyInfo{}, "", fmt.Errorf("public key is empty")
	}
	upper := strings.ToUpper(trimmed)
	if strings.Contains(upper, "PRIVATE KEY") {
		return SSHKeyInfo{}, "", fmt.Errorf("that is a PRIVATE key — never upload private keys to the server; paste only the public key (.pub)")
	}
	var nonEmpty []string
	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l != "" {
			nonEmpty = append(nonEmpty, l)
		}
	}
	if len(nonEmpty) != 1 {
		return SSHKeyInfo{}, "", fmt.Errorf("paste exactly one public key line at a time")
	}

	pub, parsedComment, options, _, err := ssh.ParseAuthorizedKey([]byte(nonEmpty[0]))
	if err != nil {
		return SSHKeyInfo{}, "", fmt.Errorf("invalid OpenSSH public key format: %w", err)
	}
	if len(options) > 0 {
		return SSHKeyInfo{}, "", fmt.Errorf("authorized_keys option prefixes (%s) are not permitted; paste the standard key line", options[0])
	}

	comment := sanitizeKeyComment(customComment)
	if comment == "" {
		comment = sanitizeKeyComment(parsedComment)
	}

	baseLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fullLine := baseLine
	if comment != "" {
		fullLine = baseLine + " " + comment
	}

	bits := keyBitLength(pub)
	weak := pub.Type() == "ssh-dss" || (strings.HasPrefix(pub.Type(), "ssh-rsa") && bits > 0 && bits < 2048)

	info := SSHKeyInfo{
		Fingerprint: ssh.FingerprintSHA256(pub),
		KeyType:     pub.Type(),
		Bits:        bits,
		Comment:     comment,
		PublicKey:   fullLine,
		Preview:     formatKeyPreview(baseLine),
		Weak:        weak,
	}
	return info, fullLine, nil
}

// ParseAuthorizedKeysFile extracts valid public keys and counts unrecognized non-comment lines.
func ParseAuthorizedKeysFile(content string) (keys []SSHKeyInfo, ignoredLines int) {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			ignoredLines++
			continue
		}
		baseLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
		cleanComment := sanitizeKeyComment(comment)
		fullLine := line
		bits := keyBitLength(pub)
		keys = append(keys, SSHKeyInfo{
			Fingerprint: ssh.FingerprintSHA256(pub),
			KeyType:     pub.Type(),
			Bits:        bits,
			Comment:     cleanComment,
			PublicKey:   fullLine,
			Preview:     formatKeyPreview(baseLine),
			Weak:        pub.Type() == "ssh-dss" || (strings.HasPrefix(pub.Type(), "ssh-rsa") && bits > 0 && bits < 2048),
		})
	}
	return keys, ignoredLines
}

// AddAuthorizedKey appends a validated, non-duplicate OpenSSH public key line.
func AddAuthorizedKey(existingContent, rawPubKey, customComment string) (string, SSHKeyInfo, error) {
	info, canonicalLine, err := ParseAndNormalizePublicKey(rawPubKey, customComment)
	if err != nil {
		return "", SSHKeyInfo{}, err
	}
	existingKeys, _ := ParseAuthorizedKeysFile(existingContent)
	for _, k := range existingKeys {
		if k.Fingerprint == info.Fingerprint {
			return "", SSHKeyInfo{}, fmt.Errorf("SSH key %s is already installed", info.Fingerprint)
		}
	}
	trimmed := strings.TrimRight(existingContent, "\r\n")
	if trimmed == "" {
		return canonicalLine + "\n", info, nil
	}
	return trimmed + "\n" + canonicalLine + "\n", info, nil
}

// RemoveAuthorizedKey deletes keys matching fingerprint while enforcing the anti-lockout guard.
func RemoveAuthorizedKey(existingContent, fingerprint string, allowEmpty bool) (updated string, removed bool, remaining int, err error) {
	targetFP := strings.TrimSpace(fingerprint)
	if targetFP == "" {
		return "", false, 0, fmt.Errorf("fingerprint is required")
	}
	var keptLines []string
	for _, rawLine := range strings.Split(strings.TrimRight(existingContent, "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			if rawLine != "" {
				keptLines = append(keptLines, rawLine)
			}
			continue
		}
		pub, _, _, _, pErr := ssh.ParseAuthorizedKey([]byte(line))
		if pErr == nil && ssh.FingerprintSHA256(pub) == targetFP {
			removed = true
			continue
		}
		if pErr == nil {
			remaining++
		}
		keptLines = append(keptLines, rawLine)
	}
	if !removed {
		return "", false, remaining, fmt.Errorf("SSH key %s was not found in authorized_keys", targetFP)
	}
	if remaining == 0 && !allowEmpty {
		return "", false, 0, fmt.Errorf("anti-lockout guard: cannot delete the last SSH key while SSH password authentication is disabled")
	}
	if len(keptLines) == 0 {
		return "", true, 0, nil
	}
	return strings.Join(keptLines, "\n") + "\n", true, remaining, nil
}

// GenerateEd25519Keypair creates a fresh Ed25519 OpenSSH keypair in memory without storing the private key.
func GenerateEd25519Keypair(comment string) (authorizedLine string, privateKeyPEM string, info SSHKeyInfo, err error) {
	cleanComment := sanitizeKeyComment(comment)
	if cleanComment == "" {
		cleanComment = "manekpanel-admin"
	}
	pubRaw, privRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", SSHKeyInfo{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		return "", "", SSHKeyInfo{}, fmt.Errorf("encode public key: %w", err)
	}
	pemBlk, err := ssh.MarshalPrivateKey(privRaw, cleanComment)
	if err != nil {
		return "", "", SSHKeyInfo{}, fmt.Errorf("encode private key: %w", err)
	}
	privPEM := string(pem.EncodeToMemory(pemBlk))
	baseLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	authLine := baseLine + " " + cleanComment
	info = SSHKeyInfo{
		Fingerprint: ssh.FingerprintSHA256(sshPub),
		KeyType:     sshPub.Type(),
		Bits:        256,
		Comment:     cleanComment,
		PublicKey:   authLine,
		Preview:     formatKeyPreview(baseLine),
		Weak:        false,
	}
	return authLine, privPEM, info, nil
}

// RenderSysctlHardeningConfig formats /etc/sysctl.d/99-manekpanel-hardening.conf cleanly.
func RenderSysctlHardeningConfig(s SysctlHardening, includeIPv6 bool) string {
	bInt := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	invInt := func(v bool) int {
		if v {
			return 0
		}
		return 1
	}
	var b strings.Builder
	b.WriteString("# Managed by ManekPanel — Kernel & Network Hardening\n")
	b.WriteString(fmt.Sprintf("net.ipv4.tcp_syncookies = %d\n", bInt(s.Syncookies)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.all.accept_redirects = %d\n", invInt(s.DisableRedirects)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.default.accept_redirects = %d\n", invInt(s.DisableRedirects)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.all.send_redirects = %d\n", invInt(s.DisableRedirects)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.default.send_redirects = %d\n", invInt(s.DisableRedirects)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.all.accept_source_route = %d\n", invInt(s.DisableRedirects)))
	if includeIPv6 {
		b.WriteString(fmt.Sprintf("net.ipv6.conf.all.accept_redirects = %d\n", invInt(s.DisableRedirects)))
		b.WriteString(fmt.Sprintf("net.ipv6.conf.default.accept_redirects = %d\n", invInt(s.DisableRedirects)))
		b.WriteString(fmt.Sprintf("net.ipv6.conf.all.accept_source_route = %d\n", invInt(s.DisableRedirects)))
	}
	b.WriteString(fmt.Sprintf("net.ipv4.conf.all.rp_filter = %d\n", bInt(s.ReversePathFilter)))
	b.WriteString(fmt.Sprintf("net.ipv4.conf.default.rp_filter = %d\n", bInt(s.ReversePathFilter)))
	b.WriteString(fmt.Sprintf("kernel.dmesg_restrict = %d\n", bInt(s.RestrictKernelLogs)))
	b.WriteString(fmt.Sprintf("kernel.kptr_restrict = %d\n", bInt(s.RestrictKernelLogs)))
	return b.String()
}

// RenderSSHFail2banJail keeps the Fail2ban sshd jail aligned with the active SSH port and thresholds.
func RenderSSHFail2banJail(port, maxRetry, findTimeSec, banTimeSec int, useSystemdBackend bool) string {
	ports := []string{"ssh", "22"}
	if port > 0 && port != 22 && port <= 65535 {
		ports = append(ports, strconv.Itoa(port))
	}
	if maxRetry < 2 {
		maxRetry = 5
	}
	if findTimeSec < 60 {
		findTimeSec = 600
	}
	if banTimeSec < 60 {
		banTimeSec = 3600
	}
	var b strings.Builder
	b.WriteString("[sshd]\n")
	b.WriteString("enabled = true\n")
	b.WriteString(fmt.Sprintf("port = %s\n", strings.Join(ports, ",")))
	if useSystemdBackend {
		b.WriteString("backend = systemd\n")
	}
	b.WriteString(fmt.Sprintf("maxretry = %d\n", maxRetry))
	b.WriteString(fmt.Sprintf("findtime = %d\n", findTimeSec))
	b.WriteString(fmt.Sprintf("bantime = %d\n", banTimeSec))
	return b.String()
}
