package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/security/host"
)

const (
	sshdMainConfigPath     = "/etc/ssh/sshd_config"
	sshdDropInDir          = "/etc/ssh/sshd_config.d"
	sshdManagedDropInPath  = "/etc/ssh/sshd_config.d/" + host.ManagedDropInName
	sshdSocketDropInPath   = "/etc/systemd/system/ssh.socket.d/00-manekpanel-port.conf"
	sysctlHardeningPath    = "/etc/sysctl.d/99-manekpanel-hardening.conf"
	fail2banSSHDJailPath   = "/etc/fail2ban/jail.d/00-manekpanel-sshd.conf"
	aptAutoUpgradesPath    = "/etc/apt/apt.conf.d/20auto-upgrades"
	installEnvPath         = "/etc/manekpanel/install.env"
)

func dispatchSecurityOps(req rpc.Request) (any, bool, error) {
	switch req.Method {
	case "GetHostSecurityStatus":
		res, err := collectHostSecurityStatus()
		return res, true, err

	case "ApplySSHPolicy":
		var p rpc.ApplySSHPolicyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := applySSHPolicy(p.Policy)
		return res, true, err

	case "AddSSHKey":
		var p rpc.AddSSHKeyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := addRootSSHKey(p)
		return res, true, err

	case "GenerateSSHKey":
		var p rpc.GenerateSSHKeyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := generateRootSSHKey(p)
		return res, true, err

	case "RemoveSSHKey":
		var p rpc.RemoveSSHKeyParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := removeRootSSHKey(p)
		return res, true, err

	case "ApplySysctlHardening":
		var p rpc.SysctlHardeningParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, true, err
		}
		res, err := applySysctlHardening(p)
		return res, true, err

	default:
		return nil, false, nil
	}
}

func resolveRootSSHPaths() (sshDir, authKeysPath string) {
	home := "/root"
	if u, err := user.Lookup("root"); err == nil && strings.TrimSpace(u.HomeDir) != "" {
		home = u.HomeDir
	}
	sshDir = filepath.Join(home, ".ssh")
	authKeysPath = filepath.Join(sshDir, "authorized_keys")
	return sshDir, authKeysPath
}

func detectSSHServiceUnit(ctx context.Context) (unit string, active bool, socketActivated bool) {
	for _, cand := range []string{"ssh", "sshd"} {
		if exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", cand).Run() == nil {
			unit = cand
			active = true
			break
		}
	}
	if unit == "" {
		for _, cand := range []string{"ssh.service", "sshd.service"} {
			if out, err := exec.CommandContext(ctx, "systemctl", "list-unit-files", cand).Output(); err == nil && strings.Contains(string(out), cand) {
				unit = strings.TrimSuffix(cand, ".service")
				break
			}
		}
	}
	if unit == "" {
		unit = "ssh"
	}
	if exec.CommandContext(ctx, "systemctl", "is-enabled", "--quiet", "ssh.socket").Run() == nil ||
		exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "ssh.socket").Run() == nil {
		socketActivated = true
	}
	return unit, active, socketActivated
}

func readSysctlBool(procRelPath string) bool {
	raw, err := os.ReadFile(filepath.Join("/proc/sys", procRelPath))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

func readSysctlZero(procRelPath string) bool {
	raw, err := os.ReadFile(filepath.Join("/proc/sys", procRelPath))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "0"
}

func readLiveSysctlHardening() host.SysctlHardening {
	return host.SysctlHardening{
		Syncookies: readSysctlBool("net/ipv4/tcp_syncookies"),
		DisableRedirects: readSysctlZero("net/ipv4/conf/all/accept_redirects") &&
			readSysctlZero("net/ipv4/conf/default/accept_redirects") &&
			readSysctlZero("net/ipv4/conf/all/send_redirects") &&
			readSysctlZero("net/ipv4/conf/all/accept_source_route"),
		ReversePathFilter: readSysctlBool("net/ipv4/conf/all/rp_filter") &&
			readSysctlBool("net/ipv4/conf/default/rp_filter"),
		RestrictKernelLogs: readSysctlBool("kernel/dmesg_restrict") &&
			readSysctlBool("kernel/kptr_restrict"),
	}
}

func detectUnattendedUpgrades() (installed, enabled bool) {
	if _, err := os.Stat("/usr/bin/unattended-upgrade"); err == nil {
		installed = true
	} else if _, err := os.Stat("/usr/bin/unattended-upgrades"); err == nil {
		installed = true
	}
	if !installed {
		return false, false
	}
	raw, err := os.ReadFile(aptAutoUpgradesPath)
	if err != nil {
		return true, false
	}
	txt := string(raw)
	if strings.Contains(txt, `APT::Periodic::Unattended-Upgrade "1"`) ||
		strings.Contains(txt, `APT::Periodic::Unattended-Upgrade "true"`) {
		enabled = true
	}
	return true, enabled
}

func readDropInFiles() map[string]string {
	out := map[string]string{}
	entries, err := os.ReadDir(sshdDropInDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		if b, rErr := os.ReadFile(filepath.Join(sshdDropInDir, e.Name())); rErr == nil {
			out[e.Name()] = string(b)
		}
	}
	return out
}

func inspectSSHD(ctx context.Context) (valid bool, errText string, sshdTOut string, kbdSupported bool) {
	_ = os.MkdirAll("/run/sshd", 0o755)
	if out, err := exec.CommandContext(ctx, "sshd", "-t").CombinedOutput(); err != nil {
		return false, strings.TrimSpace(string(out)), "", false
	}
	tOut, err := exec.CommandContext(ctx, "sshd", "-T").CombinedOutput()
	if err != nil {
		return false, strings.TrimSpace(string(tOut)), "", false
	}
	txt := string(tOut)
	kbdSupported = strings.Contains(strings.ToLower(txt), "kbdinteractiveauthentication")
	return true, "", txt, kbdSupported
}

func collectHostSecurityStatus() (*rpc.HostSecurityStatusResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	sshDir, authKeysPath := resolveRootSSHPaths()
	unit, active, sockAct := detectSSHServiceUnit(ctx)
	valid, cfgErr, sshdTOut, _ := inspectSSHD(ctx)
	eff := host.ParseEffectiveSSHDConfig(sshdTOut)

	dropIns := readDropInFiles()
	_, managedExists := dropIns[host.ManagedDropInName]
	overridden, higher := host.DetectDropInOverrides(dropIns)

	var keys []host.SSHKeyInfo
	var ignored int
	if rawKeys, err := os.ReadFile(authKeysPath); err == nil {
		keys, ignored = host.ParseAuthorizedKeysFile(string(rawKeys))
	}

	dirPermOK := true
	if st, err := os.Stat(sshDir); err == nil {
		dirPermOK = st.IsDir() && (st.Mode().Perm()&0o077) == 0
	}
	filePermOK := true
	if st, err := os.Stat(authKeysPath); err == nil {
		filePermOK = !st.IsDir() && (st.Mode().Perm()&0o077) == 0
	}

	f2b := fail2banStatus()
	var f2bSSHDActive bool
	var f2bSSHDBanned int
	for _, j := range f2b.Jails {
		if j.Name == "sshd" {
			f2bSSHDActive = true
			f2bSSHDBanned = len(j.BannedIPs)
			break
		}
	}

	uaInstalled, uaEnabled := detectUnattendedUpgrades()

	var warnings []string
	if !valid && cfgErr != "" {
		warnings = append(warnings, "OpenSSH syntax check reported: "+cfgErr)
	}
	if len(higher) > 0 {
		warnings = append(warnings, "Higher-priority sshd_config.d files may override directives: "+strings.Join(higher, ", "))
	}
	if !dirPermOK || !filePermOK {
		warnings = append(warnings, "StrictModes warning: ~/.ssh or authorized_keys permissions are too open (must be 0700 / 0600); adding/saving keys fixes this automatically.")
	}
	if eff.KbdInteractiveEnabled && !eff.Policy.PasswordAuthentication {
		warnings = append(warnings, "Keyboard-Interactive / PAM auth is still enabled in OpenSSH and may accept passwords; click Apply SSH Policy to disable both.")
	}
	if len(eff.ListeningPorts) > 1 {
		warnings = append(warnings, fmt.Sprintf("OpenSSH is configured to listen on multiple ports (%v) because an uncommented Port directive also exists elsewhere in /etc/ssh/sshd_config.", eff.ListeningPorts))
	}

	return &rpc.HostSecurityStatusResult{
		SSHDActive:                  active,
		SSHDUnit:                    unit,
		SSHDConfigValid:             valid,
		SSHDConfigError:             cfgErr,
		SocketActivated:             sockAct,
		KbdInteractiveEnabled:       eff.KbdInteractiveEnabled,
		ManagedDropInActive:         managedExists,
		OverriddenDropIns:           overridden,
		HigherPriorityDropIns:       higher,
		ListeningPorts:              eff.ListeningPorts,
		SSH:                         eff.Policy,
		AuthorizedKeysPath:          authKeysPath,
		SSHDirPermOK:                dirPermOK,
		AuthKeysPermOK:              filePermOK,
		AuthorizedKeys:              keys,
		IgnoredKeyLines:             ignored,
		Sysctl:                      readLiveSysctlHardening(),
		Fail2banSSHDActive:          f2bSSHDActive,
		Fail2banSSHDBanned:          f2bSSHDBanned,
		UnattendedUpgradesInstalled: uaInstalled,
		UnattendedUpgradesEnabled:   uaEnabled,
		ActiveFirewallSSHPort:       detectCustomSSHPort(),
		Warnings:                    warnings,
	}, nil
}

func ensureSSHDIncludeDropIn() error {
	raw, err := os.ReadFile(sshdMainConfigPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", sshdMainConfigPath, err)
	}
	low := strings.ToLower(string(raw))
	if strings.Contains(low, "sshd_config.d/*.conf") || strings.Contains(low, "sshd_config.d/") {
		return nil
	}
	backupPath := sshdMainConfigPath + ".manekpanel.bak"
	if _, sErr := os.Stat(backupPath); errors.Is(sErr, os.ErrNotExist) {
		_ = os.WriteFile(backupPath, raw, 0o600)
	}
	updated := "Include /etc/ssh/sshd_config.d/*.conf\n" + string(raw)
	return atomicWriteRootFile(sshdMainConfigPath, []byte(updated), 0o644)
}

func atomicWriteRootFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".manekpanel-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if os.Geteuid() == 0 {
		_ = tmp.Chown(0, 0)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func writeRootAuthorizedKeys(content string) error {
	sshDir, authKeysPath := resolveRootSSHPaths()
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(sshDir, 0o700)
	if os.Geteuid() == 0 {
		_ = os.Chown(sshDir, 0, 0)
	}
	return atomicWriteRootFile(authKeysPath, []byte(content), 0o600)
}

func readExistingRootAuthorizedKeys() string {
	_, authKeysPath := resolveRootSSHPaths()
	raw, err := os.ReadFile(authKeysPath)
	if err != nil {
		return ""
	}
	return string(raw)
}

func addRootSSHKey(p rpc.AddSSHKeyParams) (*rpc.SSHKeyManageResult, error) {
	cur := readExistingRootAuthorizedKeys()
	updated, added, err := host.AddAuthorizedKey(cur, p.PublicKey, p.Comment)
	if err != nil {
		return nil, err
	}
	if err := writeRootAuthorizedKeys(updated); err != nil {
		return nil, err
	}
	st, err := collectHostSecurityStatus()
	if err != nil {
		return nil, err
	}
	return &rpc.SSHKeyManageResult{Status: st, Key: added}, nil
}

func generateRootSSHKey(p rpc.GenerateSSHKeyParams) (*rpc.SSHKeyGenerateResult, error) {
	authLine, privPEM, info, err := host.GenerateEd25519Keypair(p.Comment)
	if err != nil {
		return nil, err
	}
	cur := readExistingRootAuthorizedKeys()
	updated, _, err := host.AddAuthorizedKey(cur, authLine, info.Comment)
	if err != nil {
		return nil, err
	}
	if err := writeRootAuthorizedKeys(updated); err != nil {
		return nil, err
	}
	st, err := collectHostSecurityStatus()
	if err != nil {
		return nil, err
	}
	return &rpc.SSHKeyGenerateResult{
		Status:        st,
		Key:           info,
		PrivateKeyPEM: privPEM,
	}, nil
}

func removeRootSSHKey(p rpc.RemoveSSHKeyParams) (*rpc.SSHKeyManageResult, error) {
	stBefore, err := collectHostSecurityStatus()
	if err != nil {
		return nil, err
	}
	allowEmpty := stBefore.SSH.PasswordAuthentication
	cur := readExistingRootAuthorizedKeys()
	updated, _, _, err := host.RemoveAuthorizedKey(cur, p.Fingerprint, allowEmpty)
	if err != nil {
		return nil, err
	}
	if err := writeRootAuthorizedKeys(updated); err != nil {
		return nil, err
	}
	stAfter, err := collectHostSecurityStatus()
	if err != nil {
		return nil, err
	}
	return &rpc.SSHKeyManageResult{Status: stAfter}, nil
}

func applySSHPolicy(policy host.SSHPolicy) (*rpc.HostSecurityStatusResult, error) {
	curKeys, _ := host.ParseAuthorizedKeysFile(readExistingRootAuthorizedKeys())
	if err := host.ValidateSSHPolicy(policy, len(curKeys)); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := os.MkdirAll(sshdDropInDir, 0o755); err != nil {
		return nil, err
	}
	if err := ensureSSHDIncludeDropIn(); err != nil {
		return nil, err
	}

	validBefore, cfgErrBefore, beforeT, kbdSupported := inspectSSHD(ctx)
	if !validBefore && cfgErrBefore != "" {
		return nil, fmt.Errorf("existing OpenSSH config has errors (fix before changing): %s", cfgErrBefore)
	}
	beforeEff := host.ParseEffectiveSSHDConfig(beforeT)
	previousPort := beforeEff.Policy.Port

	prevDropIn, hadPrev := readIfExists(sshdManagedDropInPath)
	dropInContent := host.RenderSSHDropInConfig(policy, kbdSupported)
	if err := atomicWriteRootFile(sshdManagedDropInPath, []byte(dropInContent), 0o644); err != nil {
		return nil, err
	}

	rollbackDropIn := func() {
		if hadPrev {
			_ = atomicWriteRootFile(sshdManagedDropInPath, prevDropIn, 0o644)
		} else {
			_ = os.Remove(sshdManagedDropInPath)
		}
	}

	_ = os.MkdirAll("/run/sshd", 0o755)
	if out, err := exec.CommandContext(ctx, "sshd", "-t").CombinedOutput(); err != nil {
		rollbackDropIn()
		return nil, fmt.Errorf("sshd -t rejected configuration: %s", strings.TrimSpace(string(out)))
	}
	_, _, afterT, _ := inspectSSHD(ctx)
	afterEff := host.ParseEffectiveSSHDConfig(afterT)
	if err := host.VerifyEffectivePolicyApplied(policy, afterEff); err != nil {
		rollbackDropIn()
		return nil, err
	}

	if _, err := os.Stat("/etc/manekpanel"); err == nil {
		_ = upsertEnvFile(installEnvPath, "SSH_PORT", strconv.Itoa(policy.Port), "root")
	}

	// Open new SSH port in nftables BEFORE switching listening sockets.
	if fwRaw, err := os.ReadFile("/etc/nftables.d/manekpanel.nft"); err == nil {
		updatedFW := string(fwRaw)
		if !strings.Contains(updatedFW, fmt.Sprintf(" %d", policy.Port)) && !strings.Contains(updatedFW, fmt.Sprintf("{ %d,", policy.Port)) {
			updatedFW = strings.Replace(updatedFW, "tcp dport {", fmt.Sprintf("tcp dport { %d,", policy.Port), 1)
			if err := atomicWriteRootFile("/etc/nftables.d/manekpanel.nft", []byte(updatedFW), 0o640); err == nil {
				_ = exec.CommandContext(ctx, "nft", "-f", "/etc/nftables.d/manekpanel.nft").Run()
			}
		}
	}

	// Sync Fail2ban sshd jail so brute-force bans follow custom SSH port.
	syncFail2banSSHDJail(ctx, policy.Port, 0, 0, 0)

	unit, unitActive, sockAct := detectSSHServiceUnit(ctx)
	if sockAct && policy.Port != previousPort {
		prevSock, hadPrevSock := readIfExists(sshdSocketDropInPath)
		rollbackSock := func() {
			if hadPrevSock {
				_ = atomicWriteRootFile(sshdSocketDropInPath, prevSock, 0o644)
			} else {
				_ = os.Remove(sshdSocketDropInPath)
			}
			_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
		}
		sockConf := fmt.Sprintf("# Managed by ManekPanel\n[Socket]\nListenStream=\nListenStream=%d\n", policy.Port)
		if err := atomicWriteRootFile(sshdSocketDropInPath, []byte(sockConf), 0o644); err != nil {
			rollbackDropIn()
			return nil, fmt.Errorf("write ssh.socket override: %w", err)
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			rollbackSock()
			rollbackDropIn()
			return nil, fmt.Errorf("systemctl daemon-reload: %s", strings.TrimSpace(string(out)))
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", "ssh.socket").CombinedOutput(); err != nil {
			rollbackSock()
			rollbackDropIn()
			return nil, fmt.Errorf("systemctl restart ssh.socket: %s", strings.TrimSpace(string(out)))
		}
	}
	if !sockAct || unitActive {
		if out, err := exec.CommandContext(ctx, "systemctl", "reload-or-restart", unit).CombinedOutput(); err != nil {
			rollbackDropIn()
			return nil, fmt.Errorf("systemctl reload %s: %s", unit, strings.TrimSpace(string(out)))
		}
	}

	return collectHostSecurityStatus()
}

func syncFail2banSSHDJail(ctx context.Context, sshPort, maxRetry, findTimeSec, banTimeSec int) {
	if _, err := os.Stat("/etc/fail2ban/jail.d"); err != nil {
		return
	}
	_, authLogErr := os.Stat("/var/log/auth.log")
	useSystemd := os.IsNotExist(authLogErr)
	if maxRetry <= 0 || findTimeSec <= 0 || banTimeSec <= 0 {
		maxRetry, findTimeSec, banTimeSec = readCurrentFail2banSSHDParams()
	}
	content := host.RenderSSHFail2banJail(sshPort, maxRetry, findTimeSec, banTimeSec, useSystemd)
	if err := atomicWriteRootFile(fail2banSSHDJailPath, []byte(content), 0o644); err == nil {
		_ = exec.CommandContext(ctx, "systemctl", "reload-or-restart", "fail2ban").Run()
	}
}

func readCurrentFail2banSSHDParams() (maxRetry, findTimeSec, banTimeSec int) {
	maxRetry, findTimeSec, banTimeSec = 5, 600, 3600
	for _, path := range []string{fail2banSSHDJailPath, "/etc/fail2ban/jail.d/stalwart.conf"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			k := strings.TrimSpace(parts[0])
			v, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
			switch k {
			case "maxretry":
				if v >= 2 {
					maxRetry = v
				}
			case "findtime":
				if v >= 60 {
					findTimeSec = v
				}
			case "bantime":
				if v >= 60 {
					banTimeSec = v
				}
			}
		}
		break
	}
	return maxRetry, findTimeSec, banTimeSec
}

func hasSysctlIPv6() bool {
	_, err := os.Stat("/proc/sys/net/ipv6/conf/all/accept_redirects")
	return err == nil
}

func applySysctlHardening(p rpc.SysctlHardeningParams) (*rpc.HostSecurityStatusResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	content := host.RenderSysctlHardeningConfig(p.Sysctl, hasSysctlIPv6())
	if err := atomicWriteRootFile(sysctlHardeningPath, []byte(content), 0o644); err != nil {
		return nil, err
	}
	if out, err := exec.CommandContext(ctx, "sysctl", "-e", "-p", sysctlHardeningPath).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sysctl apply failed: %s", strings.TrimSpace(string(out)))
	}

	if p.EnableUnattendedUpgrades != nil {
		installed, _ := detectUnattendedUpgrades()
		if !installed {
			return nil, fmt.Errorf("unattended-upgrades package is not installed on this server")
		}
		val := "0"
		if *p.EnableUnattendedUpgrades {
			val = "1"
		}
		aptConf := fmt.Sprintf("APT::Periodic::Update-Package-Lists \"%s\";\nAPT::Periodic::Unattended-Upgrade \"%s\";\n", val, val)
		if err := atomicWriteRootFile(aptAutoUpgradesPath, []byte(aptConf), 0o644); err != nil {
			return nil, err
		}
	}

	return collectHostSecurityStatus()
}
