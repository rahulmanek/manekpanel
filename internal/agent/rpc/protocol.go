package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/rahulmanek/manekpanel/internal/backup"
	"github.com/rahulmanek/manekpanel/internal/security/host"
)

// Request represents an allowlisted RPC call from manekpanel-api to manekpanel-agent.
type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response represents the structured RPC reply from manekpanel-agent.
type Response struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type BlobWriteParams struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

type BlobNameParams struct {
	Name string `json:"name"`
}

type BlobReadResult struct {
	Data []byte `json:"data"`
}

type ServiceParams struct {
	Service string `json:"service"`
	Lines   int    `json:"lines,omitempty"`
}

type ServiceStatus struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	State  string `json:"state"`
}

type SystemStatusResult struct {
	Hostname    string          `json:"hostname"`
	Timezone    string          `json:"timezone,omitempty"`
	UptimeSec   int64           `json:"uptime_sec"`
	LoadAvg1    float64         `json:"load_avg_1"`
	LoadAvg5    float64         `json:"load_avg_5,omitempty"`
	CPUPercent  float64         `json:"cpu_percent,omitempty"`
	MemTotalMB  uint64          `json:"mem_total_mb"`
	MemUsedMB   uint64          `json:"mem_used_mb"`
	DiskTotalGB uint64          `json:"disk_total_gb"`
	DiskUsedGB  uint64          `json:"disk_used_gb"`
	NetRxBps    int64           `json:"net_rx_bps,omitempty"`
	NetTxBps    int64           `json:"net_tx_bps,omitempty"`
	Services    []ServiceStatus `json:"services"`
}

type ServerTimezoneParams struct {
	Timezone string `json:"timezone"`
}

type TailLogsResult struct {
	Lines []string `json:"lines"`
}

// --- Phase 2: Hosting, AutoSSL, File Manager & DB Provisioning ---

type WebsiteConfigParams struct {
	Domain      string `json:"domain"`
	DocRoot     string `json:"doc_root"`
	Content     string `json:"content"`
	RuntimeType string `json:"runtime_type,omitempty"`
	PHPVersion  string `json:"php_version,omitempty"`
}

type PHPRuntimeInfo struct {
	Version    string `json:"version"`
	SocketPath string `json:"socket_path"`
	Active     bool   `json:"active"`
}

type ListPHPRuntimesResult struct {
	Runtimes []PHPRuntimeInfo `json:"runtimes"`
}

type DomainOnlyParams struct {
	Domain string `json:"domain"`
}

type DomainCleanupParams struct {
	Domain        string `json:"domain"`
	DeleteCerts   bool   `json:"delete_certs,omitempty"`
	DeleteDocRoot bool   `json:"delete_doc_root,omitempty"`
	DocRoot       string `json:"doc_root,omitempty"`
	ProtectHost   string `json:"protect_host,omitempty"`
}

type IssueSSLParams struct {
	Domain       string   `json:"domain"`
	Aliases      []string `json:"aliases,omitempty"`
	Email        string   `json:"email"`
	NginxContent string   `json:"nginx_content"`
}

type IssueSSLResult struct {
	CertPath  string    `json:"cert_path"`
	KeyPath   string    `json:"key_path"`
	ExpiresAt time.Time `json:"expires_at"`
}

type FsEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
}

type FsPathParams struct {
	Path string `json:"path"`
}

type FsWriteParams struct {
	Path string `json:"path"`
	Data []byte `json:"data"`
}

type FsArchiveParams struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

type FsListResult struct {
	Entries []FsEntry `json:"entries"`
}

type FsReadResult struct {
	Data []byte `json:"data"`
}

type DBProvisionParams struct {
	Engine string `json:"engine"` // postgresql | mariadb
	DBName string `json:"db_name"`
	DBUser string `json:"db_user"`
	DBPass string `json:"db_pass,omitempty"`
}

// --- Phase 3: Firewall, Fail2ban, Restic Backups, Cron ---

type FirewallApplyParams struct {
	Script string `json:"script"`
}

type Fail2banJail struct {
	Name      string   `json:"name"`
	BannedIPs []string `json:"banned_ips"`
}

type Fail2banStatusResult struct {
	Available bool           `json:"available"`
	Jails     []Fail2banJail `json:"jails"`
}

type Fail2banUnbanParams struct {
	Jail string `json:"jail"`
	IP   string `json:"ip"`
}

type BackupRunParams struct {
	Repository    string            `json:"repository"`
	RepoPassword  string            `json:"repo_password"`
	Env           map[string]string `json:"env,omitempty"`
	IncludePaths  []string          `json:"include_paths,omitempty"`
	RetentionDays int32             `json:"retention_days,omitempty"`
	ExcludeGlobs  string            `json:"exclude_globs,omitempty"`
	PanelHostname string            `json:"panel_hostname,omitempty"`
	PanelBrand    string            `json:"panel_brand,omitempty"`
	PanelVersion  string            `json:"panel_version,omitempty"`
	SkipPrune     bool              `json:"skip_prune,omitempty"`
}

type BackupRunResult struct {
	SnapshotID string           `json:"snapshot_id"`
	SizeBytes  int64            `json:"size_bytes"`
	Output     string           `json:"output"`
	Manifest   *backup.Manifest `json:"manifest,omitempty"`
}

type BackupRepoParams struct {
	Repository   string            `json:"repository"`
	RepoPassword string            `json:"repo_password"`
	Env          map[string]string `json:"env,omitempty"`
}

type BackupSnapshotInfo struct {
	ID       string           `json:"id"`
	ShortID  string           `json:"short_id"`
	Time     string           `json:"time"`
	Hostname string           `json:"hostname"`
	Tags     []string         `json:"tags,omitempty"`
	Paths    []string         `json:"paths,omitempty"`
	Manifest *backup.Manifest `json:"manifest,omitempty"`
}

type BackupVerifyParams struct {
	Repository   string            `json:"repository"`
	RepoPassword string            `json:"repo_password"`
	Env          map[string]string `json:"env,omitempty"`
	ReadDataPct  int32             `json:"read_data_pct"`
}

type BackupVerifyResult struct {
	OK        bool   `json:"ok"`
	Output    string `json:"output"`
	SizeBytes int64  `json:"size_bytes"`
}

type BackupRestoreParams struct {
	Repository   string            `json:"repository"`
	RepoPassword string            `json:"repo_password"`
	Env          map[string]string `json:"env,omitempty"`
	SnapshotID   string            `json:"snapshot_id"`
	Scope        string            `json:"scope"`
	DomainFilter string            `json:"domain_filter,omitempty"`
}

type BackupRestoreResult struct {
	OK       bool             `json:"ok"`
	Output   string           `json:"output"`
	Manifest *backup.Manifest `json:"manifest,omitempty"`
	Warnings []string         `json:"warnings,omitempty"`
}

type CapsuleExportParams struct {
	OutputPath    string `json:"output_path"`
	Passphrase    string `json:"passphrase,omitempty"`
	Scope         string `json:"scope"`
	DomainFilter  string `json:"domain_filter,omitempty"`
	ExcludeGlobs  string `json:"exclude_globs,omitempty"`
	PanelHostname string `json:"panel_hostname,omitempty"`
	PanelBrand    string `json:"panel_brand,omitempty"`
	PanelVersion  string `json:"panel_version,omitempty"`
}

type CapsuleResult struct {
	FilePath  string           `json:"file_path"`
	SizeBytes int64            `json:"size_bytes"`
	Output    string           `json:"output"`
	Manifest  *backup.Manifest `json:"manifest,omitempty"`
}

type CapsuleImportParams struct {
	InputPath    string `json:"input_path"`
	Passphrase   string `json:"passphrase,omitempty"`
	Scope        string `json:"scope"`
	DomainFilter string `json:"domain_filter,omitempty"`
}

type DiskSpaceResult struct {
	Mounts []backup.DiskMountInfo `json:"mounts"`
}

type CronSyncParams struct {
	Content string `json:"content"`
}

type Fail2banConfigParams struct {
	MaxRetry    int `json:"max_retry"`
	FindTimeSec int `json:"find_time_sec"`
	BanTimeSec  int `json:"ban_time_sec"`
}

type ServerIdentityParams struct {
	Hostname   string `json:"hostname"`
	AdminEmail string `json:"admin_email"`
	IssueSSL   bool   `json:"issue_ssl"`
}

type ServerIdentityResult struct {
	Hostname   string `json:"hostname"`
	SSLEnabled bool   `json:"ssl_enabled"`
	SSLIssuer  string `json:"ssl_issuer,omitempty"`
	CertPath   string `json:"cert_path,omitempty"`
	KeyPath    string `json:"key_path,omitempty"`
	CertPEM    string `json:"cert_pem,omitempty"`
	KeyPEM     string `json:"key_pem,omitempty"`
}

type WebmailBrandingParams struct {
	AppName      string `json:"app_name"`
	Hostname     string `json:"hostname,omitempty"`
	FaviconSVG   string `json:"favicon_svg,omitempty"`
	LogoLightSVG string `json:"logo_light_svg,omitempty"`
	LogoDarkSVG  string `json:"logo_dark_svg,omitempty"`
}

type PTYTicketResult struct {
	Ticket string `json:"ticket"`
}

type StartPanelUpdateParams struct {
	Channel string `json:"channel"`
	Force   bool   `json:"force,omitempty"`
}

type PanelUpdateStatusResult struct {
	Running  bool     `json:"running"`
	LogLines []string `json:"log_lines"`
}

// --- Host & SSH Hardening RPC ---

type HostSecurityStatusResult struct {
	SSHDActive                  bool                 `json:"sshd_active"`
	SSHDUnit                    string               `json:"sshd_unit"`
	SSHDConfigValid             bool                 `json:"sshd_config_valid"`
	SSHDConfigError             string               `json:"sshd_config_error,omitempty"`
	SocketActivated             bool                 `json:"socket_activated"`
	KbdInteractiveEnabled       bool                 `json:"kbd_interactive_enabled"`
	ManagedDropInActive         bool                 `json:"managed_dropin_active"`
	OverriddenDropIns           []string             `json:"overridden_dropins,omitempty"`
	HigherPriorityDropIns       []string             `json:"higher_priority_dropins,omitempty"`
	ListeningPorts              []int                `json:"listening_ports,omitempty"`
	SSH                         host.SSHPolicy       `json:"ssh"`
	AuthorizedKeysPath          string               `json:"authorized_keys_path"`
	SSHDirPermOK                bool                 `json:"ssh_dir_perm_ok"`
	AuthKeysPermOK              bool                 `json:"auth_keys_perm_ok"`
	AuthorizedKeys              []host.SSHKeyInfo    `json:"authorized_keys"`
	IgnoredKeyLines             int                  `json:"ignored_key_lines"`
	Sysctl                      host.SysctlHardening `json:"sysctl"`
	Fail2banSSHDActive          bool                 `json:"fail2ban_sshd_active"`
	Fail2banSSHDBanned          int                  `json:"fail2ban_sshd_banned"`
	UnattendedUpgradesInstalled bool                 `json:"unattended_upgrades_installed"`
	UnattendedUpgradesEnabled   bool                 `json:"unattended_upgrades_enabled"`
	ActiveFirewallSSHPort       int                  `json:"active_firewall_ssh_port"`
	Warnings                    []string             `json:"warnings,omitempty"`
}

type ApplySSHPolicyParams struct {
	Policy host.SSHPolicy `json:"policy"`
}

type AddSSHKeyParams struct {
	PublicKey string `json:"public_key"`
	Comment   string `json:"comment,omitempty"`
}

type GenerateSSHKeyParams struct {
	Comment string `json:"comment,omitempty"`
}

type RemoveSSHKeyParams struct {
	Fingerprint string `json:"fingerprint"`
}

type SSHKeyManageResult struct {
	Status *HostSecurityStatusResult `json:"status"`
	Key    host.SSHKeyInfo           `json:"key,omitempty"`
}

type SSHKeyGenerateResult struct {
	Status        *HostSecurityStatusResult `json:"status"`
	Key           host.SSHKeyInfo           `json:"key"`
	PrivateKeyPEM string                    `json:"private_key_pem"`
}

type SysctlHardeningParams struct {
	Sysctl                    host.SysctlHardening `json:"sysctl"`
	EnableUnattendedUpgrades  *bool                `json:"enable_unattended_upgrades,omitempty"`
}

// Client talks to manekpanel-agent over a local Unix domain socket.
type Client struct {
	socketPath string
	timeout    time.Duration
}

// NewClient constructs a Unix socket RPC client for manekpanel-agent.
func NewClient(socketPath string) *Client {
	return &Client{
		socketPath: socketPath,
		timeout:    10 * time.Second,
	}
}

// Call executes one RPC method synchronously with context deadline.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}

	d := net.Dialer{Timeout: c.timeout}
	conn, err := d.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("dial manekpanel-agent (%s): %w", c.socketPath, err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(c.timeout))
	}

	req := Request{
		ID:     fmt.Sprintf("%d", time.Now().UnixNano()),
		Method: method,
		Params: rawParams,
	}
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write rpc: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read rpc: %w", err)
		}
		return fmt.Errorf("manekpanel-agent closed connection without response")
	}

	var resp Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return fmt.Errorf("decode rpc response: %w", err)
	}
	if resp.Error != "" {
		return fmt.Errorf("manekpanel-agent error: %s", resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("decode rpc result: %w", err)
		}
	}
	return nil
}

func (c *Client) SystemStatus(ctx context.Context) (*SystemStatusResult, error) {
	var res SystemStatusResult
	if err := c.Call(ctx, "SystemStatus", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) WriteQuarantineBlob(ctx context.Context, name string, data []byte) error {
	return c.Call(ctx, "WriteQuarantineBlob", BlobWriteParams{Name: name, Data: data}, nil)
}

func (c *Client) ReadQuarantineBlob(ctx context.Context, name string) ([]byte, error) {
	var res BlobReadResult
	if err := c.Call(ctx, "ReadQuarantineBlob", BlobNameParams{Name: name}, &res); err != nil {
		return nil, err
	}
	return res.Data, nil
}

func (c *Client) DeleteQuarantineBlob(ctx context.Context, name string) error {
	return c.Call(ctx, "DeleteQuarantineBlob", BlobNameParams{Name: name}, nil)
}

func (c *Client) ReloadService(ctx context.Context, service string) error {
	return c.Call(ctx, "ReloadService", ServiceParams{Service: service}, nil)
}

func (c *Client) TailLogs(ctx context.Context, service string, lines int) ([]string, error) {
	var res TailLogsResult
	if err := c.Call(ctx, "TailLogs", ServiceParams{Service: service, Lines: lines}, &res); err != nil {
		return nil, err
	}
	return res.Lines, nil
}

func (c *Client) WriteWebsiteConfig(ctx context.Context, p WebsiteConfigParams) error {
	return c.Call(ctx, "WriteWebsiteConfig", p, nil)
}

func (c *Client) DeleteWebsiteConfig(ctx context.Context, domain string) error {
	return c.Call(ctx, "DeleteWebsiteConfig", DomainOnlyParams{Domain: domain}, nil)
}

func (c *Client) CleanupWebsite(ctx context.Context, p DomainCleanupParams) error {
	return c.Call(ctx, "DeleteWebsiteConfig", p, nil)
}

func (c *Client) IssueSSL(ctx context.Context, p IssueSSLParams) (*IssueSSLResult, error) {
	var res IssueSSLResult
	if err := c.Call(ctx, "IssueSSL", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) FsList(ctx context.Context, path string) ([]FsEntry, error) {
	var res FsListResult
	if err := c.Call(ctx, "FsList", FsPathParams{Path: path}, &res); err != nil {
		return nil, err
	}
	return res.Entries, nil
}

func (c *Client) FsRead(ctx context.Context, path string) ([]byte, error) {
	var res FsReadResult
	if err := c.Call(ctx, "FsRead", FsPathParams{Path: path}, &res); err != nil {
		return nil, err
	}
	return res.Data, nil
}

func (c *Client) FsWrite(ctx context.Context, path string, data []byte) error {
	return c.Call(ctx, "FsWrite", FsWriteParams{Path: path, Data: data}, nil)
}

func (c *Client) FsMkdir(ctx context.Context, path string) error {
	return c.Call(ctx, "FsMkdir", FsPathParams{Path: path}, nil)
}

func (c *Client) FsDelete(ctx context.Context, path string) error {
	return c.Call(ctx, "FsDelete", FsPathParams{Path: path}, nil)
}

func (c *Client) FsZip(ctx context.Context, src, dst string) error {
	return c.Call(ctx, "FsZip", FsArchiveParams{Src: src, Dst: dst}, nil)
}

func (c *Client) FsUnzip(ctx context.Context, src, dst string) error {
	return c.Call(ctx, "FsUnzip", FsArchiveParams{Src: src, Dst: dst}, nil)
}

func (c *Client) ProvisionDB(ctx context.Context, p DBProvisionParams) error {
	return c.Call(ctx, "ProvisionDB", p, nil)
}

func (c *Client) DropDB(ctx context.Context, p DBProvisionParams) error {
	return c.Call(ctx, "DropDB", p, nil)
}

func (c *Client) ApplyFirewall(ctx context.Context, script string) error {
	return c.Call(ctx, "ApplyFirewall", FirewallApplyParams{Script: script}, nil)
}

func (c *Client) Fail2banStatus(ctx context.Context) (*Fail2banStatusResult, error) {
	var res Fail2banStatusResult
	if err := c.Call(ctx, "Fail2banStatus", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) Fail2banUnban(ctx context.Context, jail, ip string) error {
	return c.Call(ctx, "Fail2banUnban", Fail2banUnbanParams{Jail: jail, IP: ip}, nil)
}

func (c *Client) RunBackup(ctx context.Context, p BackupRunParams) (*BackupRunResult, error) {
	var res BackupRunResult
	if err := c.Call(ctx, "RunBackup", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ListBackupSnapshots(ctx context.Context, p BackupRepoParams) ([]BackupSnapshotInfo, error) {
	var res struct {
		Snapshots []BackupSnapshotInfo `json:"snapshots"`
	}
	if err := c.Call(ctx, "ListBackupSnapshots", p, &res); err != nil {
		return nil, err
	}
	return res.Snapshots, nil
}

func (c *Client) VerifyBackup(ctx context.Context, p BackupVerifyParams) (*BackupVerifyResult, error) {
	var res BackupVerifyResult
	if err := c.Call(ctx, "VerifyBackup", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) RestoreBackup(ctx context.Context, p BackupRestoreParams) (*BackupRestoreResult, error) {
	var res BackupRestoreResult
	if err := c.Call(ctx, "RestoreBackup", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ExportCapsule(ctx context.Context, p CapsuleExportParams) (*CapsuleResult, error) {
	var res CapsuleResult
	if err := c.Call(ctx, "ExportCapsule", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ImportCapsule(ctx context.Context, p CapsuleImportParams) (*BackupRestoreResult, error) {
	var res BackupRestoreResult
	if err := c.Call(ctx, "ImportCapsule", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) DiskSpaceStatus(ctx context.Context) (*DiskSpaceResult, error) {
	var res DiskSpaceResult
	if err := c.Call(ctx, "DiskSpaceStatus", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) SyncCronJobs(ctx context.Context, content string) error {
	return c.Call(ctx, "SyncCronJobs", CronSyncParams{Content: content}, nil)
}

func (c *Client) ApplyFail2banConfig(ctx context.Context, p Fail2banConfigParams) error {
	return c.Call(ctx, "ApplyFail2banConfig", p, nil)
}

func (c *Client) SetServerIdentity(ctx context.Context, p ServerIdentityParams) (*ServerIdentityResult, error) {
	var res ServerIdentityResult
	if err := c.Call(ctx, "SetServerIdentity", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ListPHPRuntimes(ctx context.Context) ([]PHPRuntimeInfo, error) {
	var res ListPHPRuntimesResult
	if err := c.Call(ctx, "ListPHPRuntimes", nil, &res); err != nil {
		return nil, err
	}
	return res.Runtimes, nil
}

func (c *Client) UpdateWebmailBranding(ctx context.Context, p WebmailBrandingParams) error {
	return c.Call(ctx, "UpdateWebmailBranding", p, nil)
}

// IssuePTYTicket requests a single-use short-lived token required to attach to pty.sock.
func (c *Client) IssuePTYTicket(ctx context.Context) (string, error) {
	var res PTYTicketResult
	if err := c.Call(ctx, "IssuePTYTicket", nil, &res); err != nil {
		return "", err
	}
	return res.Ticket, nil
}

// StartPanelUpdate schedules /usr/local/bin/manekpanel-update via a detached systemd unit.
func (c *Client) StartPanelUpdate(ctx context.Context, p StartPanelUpdateParams) error {
	return c.Call(ctx, "StartPanelUpdate", p, nil)
}

// PanelUpdateStatus reports whether manekpanel-upgrade.service is running and returns recent log lines.
func (c *Client) PanelUpdateStatus(ctx context.Context) (*PanelUpdateStatusResult, error) {
	var res PanelUpdateStatusResult
	if err := c.Call(ctx, "PanelUpdateStatus", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// SetServerTimezone updates the host OS timezone via timedatectl.
func (c *Client) SetServerTimezone(ctx context.Context, tz string) error {
	return c.Call(ctx, "SetServerTimezone", ServerTimezoneParams{Timezone: tz}, nil)
}

func (c *Client) GetHostSecurityStatus(ctx context.Context) (*HostSecurityStatusResult, error) {
	var res HostSecurityStatusResult
	if err := c.Call(ctx, "GetHostSecurityStatus", nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ApplySSHPolicy(ctx context.Context, p ApplySSHPolicyParams) (*HostSecurityStatusResult, error) {
	var res HostSecurityStatusResult
	if err := c.Call(ctx, "ApplySSHPolicy", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) AddSSHKey(ctx context.Context, p AddSSHKeyParams) (*SSHKeyManageResult, error) {
	var res SSHKeyManageResult
	if err := c.Call(ctx, "AddSSHKey", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) GenerateSSHKey(ctx context.Context, p GenerateSSHKeyParams) (*SSHKeyGenerateResult, error) {
	var res SSHKeyGenerateResult
	if err := c.Call(ctx, "GenerateSSHKey", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) RemoveSSHKey(ctx context.Context, p RemoveSSHKeyParams) (*SSHKeyManageResult, error) {
	var res SSHKeyManageResult
	if err := c.Call(ctx, "RemoveSSHKey", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (c *Client) ApplySysctlHardening(ctx context.Context, p SysctlHardeningParams) (*HostSecurityStatusResult, error) {
	var res HostSecurityStatusResult
	if err := c.Call(ctx, "ApplySysctlHardening", p, &res); err != nil {
		return nil, err
	}
	return &res, nil
}
