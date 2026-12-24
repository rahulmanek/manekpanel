package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/security/host"
)

type SecurityAuditCheckDTO struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Severity string `json:"severity"` // critical | recommended
	Passed   bool   `json:"passed"`
	Detail   string `json:"detail"`
}

type HostSecurityPanelDTO struct {
	TotpEnabled         bool  `json:"totp_enabled"`
	LoginMaxAttempts    int32 `json:"login_max_attempts"`
	LoginWindowMinutes  int32 `json:"login_window_minutes"`
	Fail2banMaxRetry    int32 `json:"fail2ban_maxretry"`
	Fail2banBanTimeMin  int32 `json:"fail2ban_bantime_minutes"`
	FirewallRuleCount   int   `json:"firewall_rule_count"`
}

type HostSecurityStateDTO struct {
	AgentOnline   bool                          `json:"agent_online"`
	AgentError    string                        `json:"agent_error,omitempty"`
	CanManage     bool                          `json:"can_manage"`
	Role          string                        `json:"role"`
	Hostname      string                        `json:"hostname"`
	SecurityScore int                           `json:"security_score"`
	Checks        []SecurityAuditCheckDTO       `json:"checks"`
	Host          *rpc.HostSecurityStatusResult `json:"host,omitempty"`
	Panel         HostSecurityPanelDTO          `json:"panel"`
}

type SSHKeyGeneratedDTO struct {
	Status        HostSecurityStateDTO `json:"status"`
	Key           host.SSHKeyInfo      `json:"key"`
	PrivateKeyPEM string               `json:"private_key_pem"`
	SSHCommand    string               `json:"ssh_command"`
}

func mapAgentHostErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "manekpanel-agent error: ")
	if strings.Contains(msg, "dial manekpanel-agent") || strings.Contains(msg, "connection refused") {
		return huma.Error503ServiceUnavailable("host agent unavailable: " + msg)
	}
	return huma.Error400BadRequest(msg)
}

func computeSecurityPosture(hostRes *rpc.HostSecurityStatusResult, panel HostSecurityPanelDTO) (int, []SecurityAuditCheckDTO) {
	checks := make([]SecurityAuditCheckDTO, 0, 6)

	sshPassOff := hostRes != nil && !hostRes.SSH.PasswordAuthentication && !hostRes.KbdInteractiveEnabled
	sshPassDetail := "Connect host agent to inspect live OpenSSH configuration"
	if hostRes != nil {
		if sshPassOff {
			sshPassDetail = "Password & keyboard-interactive logins are disabled in OpenSSH."
		} else if !hostRes.SSH.PasswordAuthentication && hostRes.KbdInteractiveEnabled {
			sshPassDetail = "PasswordAuthentication is off, but KbdInteractiveAuthentication (PAM) is still enabled."
		} else {
			sshPassDetail = "SSH password login is currently ON — attackers can attempt brute-force password guessing."
		}
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "ssh_password_off",
		Label:    "SSH Password Login Disabled",
		Severity: "critical",
		Passed:   sshPassOff,
		Detail:   sshPassDetail,
	})

	keysOK := hostRes != nil && len(hostRes.AuthorizedKeys) > 0 && hostRes.SSHDirPermOK && hostRes.AuthKeysPermOK
	keysDetail := "Install at least one Ed25519 or RSA >= 2048 public key before locking passwords."
	if hostRes != nil {
		if len(hostRes.AuthorizedKeys) == 0 {
			keysDetail = "0 authorized SSH keys installed for root."
		} else if !hostRes.SSHDirPermOK || !hostRes.AuthKeysPermOK {
			keysDetail = "Keys installed, but ~/.ssh permissions need tightening to 0700 / 0600."
		} else {
			weakCount := 0
			for _, k := range hostRes.AuthorizedKeys {
				if k.Weak {
					weakCount++
				}
			}
			if weakCount > 0 {
				keysOK = false
				keysDetail = fmt.Sprintf("%d weak key(s) detected (RSA < 2048 or DSA) — replace with Ed25519.", weakCount)
			} else {
				keysDetail = fmt.Sprintf("%d strong public key(s) installed with verified file permissions.", len(hostRes.AuthorizedKeys))
			}
		}
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "ssh_keys_present",
		Label:    "Strong SSH Public Keys Installed",
		Severity: "critical",
		Passed:   keysOK,
		Detail:   keysDetail,
	})

	rootSafe := hostRes != nil && (hostRes.SSH.PermitRootLogin == "prohibit-password" || hostRes.SSH.PermitRootLogin == "no")
	rootDetail := "Restrict root SSH login to Key-Only (prohibit-password) or Disabled."
	if hostRes != nil {
		switch hostRes.SSH.PermitRootLogin {
		case "prohibit-password":
			rootDetail = "Root login requires a valid cryptographic SSH key (passwords blocked)."
		case "no":
			rootDetail = "Direct root SSH login is completely disabled."
		default:
			rootDetail = "Root SSH allows password authentication — switch to Key-Only."
		}
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "ssh_root_locked",
		Label:    "Root SSH Restricted (Key-Only / No)",
		Severity: "critical",
		Passed:   rootSafe,
		Detail:   rootDetail,
	})

	sshBrute := hostRes != nil && hostRes.SSH.MaxAuthTries <= 4 && hostRes.SSH.LoginGraceTimeSec <= 45 && !hostRes.SSH.X11Forwarding
	sshBruteDetail := "Set MaxAuthTries <= 4, LoginGraceTime <= 45s, and disable X11 forwarding."
	if hostRes != nil && sshBrute {
		sshBruteDetail = fmt.Sprintf("MaxAuthTries=%d · GraceTime=%ds · X11 Forwarding disabled.", hostRes.SSH.MaxAuthTries, hostRes.SSH.LoginGraceTimeSec)
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "ssh_bruteforce_tries",
		Label:    "Tight SSH Attempt & Timeout Caps",
		Severity: "recommended",
		Passed:   sshBrute,
		Detail:   sshBruteDetail,
	})

	kernelOK := hostRes != nil && hostRes.Sysctl.Syncookies && hostRes.Sysctl.DisableRedirects && hostRes.Sysctl.ReversePathFilter
	kernelDetail := "Enable SYN cookies, ICMP redirect blocking, and anti-spoofing rp_filter."
	if hostRes != nil && kernelOK {
		kernelDetail = "Kernel SYN cookies, ICMP redirect protection, and strict reverse-path filtering are live."
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "kernel_shield",
		Label:    "Kernel SYN Flood & Spoof Shield",
		Severity: "recommended",
		Passed:   kernelOK,
		Detail:   kernelDetail,
	})

	perimeterOK := (hostRes != nil && hostRes.Fail2banSSHDActive) && panel.TotpEnabled
	perimDetail := "Ensure Fail2ban sshd jail is active and enable 2FA (TOTP) on your panel account."
	if hostRes != nil {
		if !hostRes.Fail2banSSHDActive && !panel.TotpEnabled {
			perimDetail = "SSH Fail2ban jail inactive and your panel 2FA (TOTP) is disabled."
		} else if !hostRes.Fail2banSSHDActive {
			perimDetail = "Panel 2FA is enabled, but SSH Fail2ban jail is inactive."
		} else if !panel.TotpEnabled {
			perimDetail = fmt.Sprintf("Fail2ban sshd active (%d banned); enable 2FA (TOTP) on your panel account.", hostRes.Fail2banSSHDBanned)
		} else {
			perimDetail = fmt.Sprintf("Fail2ban sshd jail active (%d banned) and account 2FA enabled.", hostRes.Fail2banSSHDBanned)
		}
	}
	checks = append(checks, SecurityAuditCheckDTO{
		ID:       "perimeter_f2b_2fa",
		Label:    "Intrusion Ban & Admin 2FA",
		Severity: "critical",
		Passed:   perimeterOK,
		Detail:   perimDetail,
	})

	passed := 0
	for _, c := range checks {
		if c.Passed {
			passed++
		}
	}
	score := (passed * 100) / len(checks)
	return score, checks
}

func (s *server) buildHostSecurityState(ctx context.Context, u *authUser, preloaded *rpc.HostSecurityStatusResult, agentErr error) HostSecurityStateDTO {
	panel := HostSecurityPanelDTO{
		LoginMaxAttempts:   10,
		LoginWindowMinutes: 5,
		Fail2banMaxRetry:   5,
		Fail2banBanTimeMin: 60,
	}
	if s.store != nil {
		if st, err := s.store.Q.GetSystemSettings(ctx); err == nil {
			panel.LoginMaxAttempts = st.LoginMaxAttempts
			panel.LoginWindowMinutes = st.LoginWindowMinutes
			panel.Fail2banMaxRetry = st.Fail2banMaxretry
			panel.Fail2banBanTimeMin = st.Fail2banBantimeMinutes
		}
		if rules, err := s.store.Q.ListFirewallRules(ctx); err == nil {
			panel.FirewallRuleCount = len(rules)
		}
		if u != nil {
			panel.TotpEnabled = u.TOTPEnabled
			if !panel.TotpEnabled {
				if dbU, err := s.store.Q.GetUserByID(ctx, u.ID); err == nil {
					panel.TotpEnabled = dbU.TotpEnabled
				}
			}
		}
	}

	hostRes := preloaded
	var online bool
	var errMsg string
	if hostRes != nil {
		online = true
	} else if agentErr != nil {
		errMsg = agentErr.Error()
	} else if s.agent != nil {
		aCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		res, err := s.agent.GetHostSecurityStatus(aCtx)
		cancel()
		if err != nil {
			errMsg = err.Error()
		} else if res != nil {
			hostRes = res
			online = true
		}
	} else {
		errMsg = "manekpanel-agent not configured"
	}

	score, checks := computeSecurityPosture(hostRes, panel)
	role := ""
	if u != nil {
		role = u.Role
	}
	return HostSecurityStateDTO{
		AgentOnline:   online,
		AgentError:    errMsg,
		CanManage:     strings.EqualFold(role, "owner"),
		Role:          role,
		Hostname:      s.effectiveHostname(ctx),
		SecurityScore: score,
		Checks:        checks,
		Host:          hostRes,
		Panel:         panel,
	}
}

func (s *server) registerHostSecurityRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-get",
		Method:      http.MethodGet,
		Path:        "/api/v1/admin/host-security",
		Summary:     "Inspect live host SSH configuration, root authorized keys, kernel sysctl hardening, and security audit score",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
	}) (*struct {
		Body HostSecurityStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		return &struct{ Body HostSecurityStateDTO }{Body: s.buildHostSecurityState(ctx, u, nil, nil)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-ssh-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/host-security/ssh",
		Summary:     "Apply SSH authentication policy, port, and hardening controls on the host (Owner only)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string         `header:"Cookie"`
		Body   host.SSHPolicy `json:"body"`
	}) (*struct {
		Body HostSecurityStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		// Pre-validate static bounds and reserved host ports before dialing agent.
		if err := host.ValidateSSHPolicy(in.Body, 1); err != nil {
			// Pass keyCount=1 for static checks first; agent enforces exact live keyCount anti-lockout guard.
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		aCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		res, err := s.agent.ApplySSHPolicy(aCtx, rpc.ApplySSHPolicyParams{Policy: in.Body})
		cancel()
		if err != nil {
			return nil, mapAgentHostErr(err)
		}
		// Keep nftables firewall synchronized with active SSH port if rules exist in DB.
		if s.store != nil {
			_ = s.applyFirewallRulesetWithSSHPort(ctx, in.Body.Port)
		}
		s.audit(ctx, &u.ID, "admin.ssh_policy_update", "host_security", "sshd", in.Body)
		return &struct{ Body HostSecurityStateDTO }{Body: s.buildHostSecurityState(ctx, u, res, nil)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-ssh-key-add",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/host-security/ssh-keys",
		Summary:     "Validate and install an OpenSSH public key into root authorized_keys (Owner only)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			PublicKey string `json:"public_key" minLength:"16"`
			Comment   string `json:"comment,omitempty"`
		}
	}) (*struct {
		Body struct {
			Status   HostSecurityStateDTO `json:"status"`
			AddedKey host.SSHKeyInfo      `json:"added_key"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if _, _, err := host.ParseAndNormalizePublicKey(in.Body.PublicKey, in.Body.Comment); err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		aCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := s.agent.AddSSHKey(aCtx, rpc.AddSSHKeyParams{
			PublicKey: in.Body.PublicKey,
			Comment:   in.Body.Comment,
		})
		cancel()
		if err != nil {
			return nil, mapAgentHostErr(err)
		}
		s.audit(ctx, &u.ID, "admin.ssh_key_add", "host_security", res.Key.Fingerprint, map[string]any{
			"key_type": res.Key.KeyType,
			"bits":     res.Key.Bits,
			"comment":  res.Key.Comment,
		})
		out := &struct {
			Body struct {
				Status   HostSecurityStateDTO `json:"status"`
				AddedKey host.SSHKeyInfo      `json:"added_key"`
			}
		}{}
		out.Body.Status = s.buildHostSecurityState(ctx, u, res.Status, nil)
		out.Body.AddedKey = res.Key
		return out, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-ssh-key-generate",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/host-security/ssh-keys/generate",
		Summary:     "Generate a new Ed25519 SSH keypair, authorize its public key for root, and return the private key once (Owner only)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Comment string `json:"comment,omitempty"`
		}
	}) (*struct {
		Body SSHKeyGeneratedDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		comment := strings.TrimSpace(in.Body.Comment)
		if comment == "" {
			comment = fmt.Sprintf("manekpanel-%s", strings.Split(u.Email, "@")[0])
		}
		aCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := s.agent.GenerateSSHKey(aCtx, rpc.GenerateSSHKeyParams{Comment: comment})
		cancel()
		if err != nil {
			return nil, mapAgentHostErr(err)
		}
		port := 22
		if res.Status != nil && res.Status.SSH.Port > 0 {
			port = res.Status.SSH.Port
		}
		hostName := s.effectiveHostname(ctx)
		if hostName == "" {
			hostName = "YOUR_SERVER_IP"
		}
		cmd := fmt.Sprintf("ssh -i %s.pem root@%s", sanitizeKeyFilename(comment), hostName)
		if port != 22 {
			cmd = fmt.Sprintf("ssh -i %s.pem -p %d root@%s", sanitizeKeyFilename(comment), port, hostName)
		}
		s.audit(ctx, &u.ID, "admin.ssh_key_generate", "host_security", res.Key.Fingerprint, map[string]any{
			"key_type": res.Key.KeyType,
			"comment":  res.Key.Comment,
		})
		return &struct{ Body SSHKeyGeneratedDTO }{
			Body: SSHKeyGeneratedDTO{
				Status:        s.buildHostSecurityState(ctx, u, res.Status, nil),
				Key:           res.Key,
				PrivateKeyPEM: res.PrivateKeyPEM,
				SSHCommand:    cmd,
			},
		}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-ssh-key-revoke",
		Method:      http.MethodPost,
		Path:        "/api/v1/admin/host-security/ssh-keys/revoke",
		Summary:     "Remove an authorized SSH public key by SHA-256 fingerprint with anti-lockout protection (Owner only)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Fingerprint string `json:"fingerprint" minLength:"10"`
		}
	}) (*struct {
		Body HostSecurityStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		aCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		res, err := s.agent.RemoveSSHKey(aCtx, rpc.RemoveSSHKeyParams{Fingerprint: strings.TrimSpace(in.Body.Fingerprint)})
		cancel()
		if err != nil {
			return nil, mapAgentHostErr(err)
		}
		s.audit(ctx, &u.ID, "admin.ssh_key_revoke", "host_security", in.Body.Fingerprint, nil)
		return &struct{ Body HostSecurityStateDTO }{Body: s.buildHostSecurityState(ctx, u, res.Status, nil)}, nil
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-host-security-sysctl-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/host-security/sysctl",
		Summary:     "Apply kernel network hardening (SYN cookies, ICMP redirect block, rp_filter, kernel log restrictions) and auto security updates (Owner only)",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			Syncookies               bool  `json:"syncookies"`
			DisableRedirects         bool  `json:"disable_redirects"`
			ReversePathFilter        bool  `json:"reverse_path_filter"`
			RestrictKernelLogs       bool  `json:"restrict_kernel_logs"`
			EnableUnattendedUpgrades *bool `json:"enable_unattended_upgrades,omitempty"`
		}
	}) (*struct {
		Body HostSecurityStateDTO
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner")
		if err != nil {
			return nil, err
		}
		if s.agent == nil {
			return nil, huma.Error503ServiceUnavailable("manekpanel-agent unavailable")
		}
		params := rpc.SysctlHardeningParams{
			Sysctl: host.SysctlHardening{
				Syncookies:         in.Body.Syncookies,
				DisableRedirects:   in.Body.DisableRedirects,
				ReversePathFilter:  in.Body.ReversePathFilter,
				RestrictKernelLogs: in.Body.RestrictKernelLogs,
			},
			EnableUnattendedUpgrades: in.Body.EnableUnattendedUpgrades,
		}
		aCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		res, err := s.agent.ApplySysctlHardening(aCtx, params)
		cancel()
		if err != nil {
			return nil, mapAgentHostErr(err)
		}
		s.audit(ctx, &u.ID, "admin.sysctl_hardening_update", "host_security", "sysctl", in.Body)
		return &struct{ Body HostSecurityStateDTO }{Body: s.buildHostSecurityState(ctx, u, res, nil)}, nil
	})
}

func sanitizeKeyFilename(raw string) string {
	var b strings.Builder
	prevHyphen := false
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
			prevHyphen = false
		} else if !prevHyphen && b.Len() > 0 {
			b.WriteByte('-')
			prevHyphen = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "manekpanel-ssh"
	}
	return out
}
