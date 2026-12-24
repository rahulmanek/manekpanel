package host

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func makeTestRSAKey(t *testing.T, bits int, comment string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa gen %d: %v", bits, err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + comment
}

func TestSSHKeyLifecycleAndSecurityGuards(t *testing.T) {
	// 1. Generate valid Ed25519 keypair.
	authLine, privPEM, info, err := GenerateEd25519Keypair("rahul-laptop")
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	if info.KeyType != "ssh-ed25519" || info.Bits != 256 || info.Weak {
		t.Fatalf("unexpected generated key info: %+v", info)
	}
	if !strings.Contains(privPEM, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("expected OpenSSH private key PEM, got: %s", privPEM)
	}

	// 2. Reject uploading a private key into authorized_keys.
	if _, _, err := AddAuthorizedKey("", privPEM, "oops"); err == nil || !strings.Contains(err.Error(), "PRIVATE key") {
		t.Fatalf("expected private key rejection, got err=%v", err)
	}

	// 3. Reject authorized_keys option injection (command="...") and multi-line pastes.
	evilOpt := `command="/bin/evil" ` + authLine
	if _, _, err := AddAuthorizedKey("", evilOpt, ""); err == nil || !strings.Contains(err.Error(), "option prefixes") {
		t.Fatalf("expected option prefix rejection, got err=%v", err)
	}
	if _, _, err := AddAuthorizedKey("", authLine+"\n"+authLine, ""); err == nil {
		t.Fatal("expected multi-line paste rejection")
	}

	// 4. Add key cleanly and reject duplicate fingerprint.
	content, added, err := AddAuthorizedKey("", authLine, "")
	if err != nil {
		t.Fatalf("AddAuthorizedKey: %v", err)
	}
	if _, _, err := AddAuthorizedKey(content, authLine, "dup"); err == nil {
		t.Fatal("expected duplicate key error")
	}

	// 5. Anti-lockout guard blocks deleting last key when password auth is disabled.
	if _, _, _, err := RemoveAuthorizedKey(content, added.Fingerprint, false); err == nil {
		t.Fatal("expected anti-lockout guard to prevent removing last key when password auth is OFF")
	}
	// Allowed when password auth is ON (allowEmpty=true).
	empty, removed, rem, err := RemoveAuthorizedKey(content, added.Fingerprint, true)
	if err != nil || !removed || rem != 0 || empty != "" {
		t.Fatalf("expected clean removal when allowEmpty=true, got err=%v removed=%v rem=%d", err, removed, rem)
	}

	// 6. Weak RSA (<2048) flagged accurately.
	weakLine := makeTestRSAKey(t, 1024, "legacy")
	weakInfo, _, err := ParseAndNormalizePublicKey(weakLine, "")
	if err != nil {
		t.Fatalf("ParseAndNormalizePublicKey weak rsa: %v", err)
	}
	if !weakInfo.Weak || weakInfo.Bits != 1024 {
		t.Fatalf("expected 1024-bit RSA to be marked Weak=true, got %+v", weakInfo)
	}
}

func TestSSHPolicyValidationAndRendering(t *testing.T) {
	// Anti-lockout blocks turning password auth off with 0 keys.
	bad := SSHPolicy{
		Port:                   22,
		PasswordAuthentication: false,
		PubkeyAuthentication:   true,
		PermitRootLogin:        "prohibit-password",
		MaxAuthTries:           3,
		LoginGraceTimeSec:      30,
	}
	if err := ValidateSSHPolicy(bad, 0); err == nil {
		t.Fatal("expected anti-lockout rejection with 0 keys")
	}
	if err := ValidateSSHPolicy(bad, 1); err != nil {
		t.Fatalf("expected valid policy with 1 key, got %v", err)
	}

	// Reserved port conflict rejection.
	badPort := bad
	badPort.Port = 443
	if err := ValidateSSHPolicy(badPort, 1); err == nil {
		t.Fatal("expected reserved port 443 conflict rejection")
	}

	// Render drop-in & verify cloud-init override precedence check.
	conf := RenderSSHDropInConfig(bad, true)
	if !strings.Contains(conf, "PasswordAuthentication no") || !strings.Contains(conf, "KbdInteractiveAuthentication no") {
		t.Fatalf("unexpected drop-in:\n%s", conf)
	}

	overridden, higher := DetectDropInOverrides(map[string]string{
		ManagedDropInName:    conf,
		"50-cloud-init.conf": "PasswordAuthentication yes\n",
	})
	if len(overridden) != 1 || overridden[0] != "50-cloud-init.conf" || len(higher) != 0 {
		t.Fatalf("unexpected drop-in override analysis: overridden=%v higher=%v", overridden, higher)
	}

	// Parse `sshd -T` effective state.
	eff := ParseEffectiveSSHDConfig("port 2222\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password\nmaxauthtries 3\nlogingracetime 30\nx11forwarding no\nallowtcpforwarding no\n")
	if eff.Policy.Port != 2222 || eff.Policy.PasswordAuthentication || eff.KbdInteractiveEnabled || eff.Policy.X11Forwarding || eff.Policy.AllowTcpForwarding {
		t.Fatalf("unexpected ParseEffectiveSSHDConfig output: %+v", eff)
	}
	if err := VerifyEffectivePolicyApplied(bad, ParseEffectiveSSHDConfig("port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password\n")); err != nil {
		t.Fatalf("expected VerifyEffectivePolicyApplied to pass: %v", err)
	}
	if err := VerifyEffectivePolicyApplied(bad, ParseEffectiveSSHDConfig("port 22\npasswordauthentication yes\nkbdinteractiveauthentication no\npubkeyauthentication yes\npermitrootlogin prohibit-password\n")); err == nil {
		t.Fatal("expected VerifyEffectivePolicyApplied to detect shadowed PasswordAuthentication")
	}

	sysV4Only := RenderSysctlHardeningConfig(SysctlHardening{Syncookies: true, DisableRedirects: true}, false)
	if strings.Contains(sysV4Only, "net.ipv6.") {
		t.Fatalf("expected no IPv6 sysctl lines when includeIPv6=false, got:\n%s", sysV4Only)
	}
}
