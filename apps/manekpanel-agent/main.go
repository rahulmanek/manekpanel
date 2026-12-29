package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/config"
)

var (
	allowedServices = map[string]string{
		"stalwart":       "stalwart-mail",
		"postgresql":     "postgresql",
		"mariadb":        "mariadb",
		"nginx":          "nginx",
		"manekpanel-api":   "manekpanel-api",
		"manekpanel-agent": "manekpanel-agent",
		"manekpanel-sftp":  "manekpanel-sftp",
		"fail2ban":       "fail2ban",
	}
	safeBlobName = regexp.MustCompile(`^[a-zA-Z0-9._-]+\.eml$`)
)

func main() {
	cfg := config.Load()
	if err := os.MkdirAll(filepath.Dir(cfg.AgentSocketPath), 0o750); err != nil {
		log.Fatalf("mkdir socket dir: %v", err)
	}
	if err := os.MkdirAll(cfg.QuarantineDir, 0o750); err != nil {
		log.Fatalf("mkdir quarantine dir: %v", err)
	}
	recoverInterruptedBackupStage()
	_ = os.Remove(cfg.AgentSocketPath)

	ln, err := net.Listen("unix", cfg.AgentSocketPath)
	if err != nil {
		log.Fatalf("listen unix socket %s: %v", cfg.AgentSocketPath, err)
	}
	defer ln.Close()
	if err := os.Chmod(cfg.AgentSocketPath, 0o660); err != nil {
		log.Printf("warn chmod socket: %v", err)
	}

	log.Printf("manekpanel-agent listening on %s (quarantine=%s)", cfg.AgentSocketPath, cfg.QuarantineDir)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go startPTYServer(ctx, cfg.AgentSocketPath)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			log.Printf("accept err: %v", err)
			continue
		}
		go handleConn(conn, cfg)
	}
}

func handleConn(conn net.Conn, cfg config.Config) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)
	if !scanner.Scan() {
		return
	}

	var req rpc.Request
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeResp(conn, rpc.Response{Error: "invalid json request"})
		return
	}

	res, err := dispatch(req, cfg)
	resp := rpc.Response{ID: req.ID}
	if err != nil {
		resp.Error = err.Error()
	} else if res != nil {
		b, mErr := json.Marshal(res)
		if mErr != nil {
			resp.Error = mErr.Error()
		} else {
			resp.Result = b
		}
	}
	writeResp(conn, resp)
}

func writeResp(conn net.Conn, resp rpc.Response) {
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}

func dispatch(req rpc.Request, cfg config.Config) (any, error) {
	switch req.Method {
	case "SystemStatus":
		return collectSystemStatus(cfg), nil

	case "IssuePTYTicket":
		tok, err := issuePTYTicket()
		if err != nil {
			return nil, err
		}
		return rpc.PTYTicketResult{Ticket: tok}, nil

	case "WriteQuarantineBlob":
		var p rpc.BlobWriteParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, err
		}
		path, err := safeQuarantinePath(cfg.QuarantineDir, p.Name)
		if err != nil {
			return nil, err
		}
		return nil, os.WriteFile(path, p.Data, 0o640)

	case "ReadQuarantineBlob":
		var p rpc.BlobNameParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, err
		}
		path, err := safeQuarantinePath(cfg.QuarantineDir, p.Name)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return rpc.BlobReadResult{Data: b}, nil

	case "DeleteQuarantineBlob":
		var p rpc.BlobNameParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, err
		}
		path, err := safeQuarantinePath(cfg.QuarantineDir, p.Name)
		if err != nil {
			return nil, err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, nil

	case "ReloadService":
		var p rpc.ServiceParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, err
		}
		unit, ok := allowedServices[p.Service]
		if !ok {
			return nil, fmt.Errorf("service %q is not allowed", p.Service)
		}
		if p.Service == "manekpanel-agent" {
			go func() {
				time.Sleep(250 * time.Millisecond)
				_ = exec.Command("systemctl", "reload-or-restart", unit).Run()
			}()
			return nil, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "reload-or-restart", unit).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("systemctl %s: %v (%s)", unit, err, strings.TrimSpace(string(out)))
		}
		return nil, nil

	case "TailLogs":
		var p rpc.ServiceParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, err
		}
		unit, ok := allowedServices[p.Service]
		if !ok {
			return nil, fmt.Errorf("service %q is not allowed", p.Service)
		}
		lines := p.Lines
		if lines <= 0 || lines > 500 {
			lines = 100
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager").CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("journalctl %s: %v", unit, err)
		}
		rawLines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
		return rpc.TailLogsResult{Lines: rawLines}, nil

	default:
		if res, handled, err := dispatchHosting(req); handled {
			return res, err
		}
		if res, handled, err := dispatchAdminOps(req); handled {
			return res, err
		}
		return nil, fmt.Errorf("unknown rpc method %q", req.Method)
	}
}

func safeQuarantinePath(dir, name string) (string, error) {
	if !safeBlobName.MatchString(name) {
		return "", fmt.Errorf("invalid quarantine blob name %q", name)
	}
	return filepath.Join(dir, filepath.Base(name)), nil
}

func collectSystemStatus(cfg config.Config) rpc.SystemStatusResult {
	host, _ := os.Hostname()
	if host == "" {
		host = cfg.Hostname
	}
	res := rpc.SystemStatusResult{
		Hostname: host,
		Timezone: readHostTimezone(),
	}

	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if up, err := strconv.ParseFloat(fields[0], 64); err == nil {
				res.UptimeSec = int64(up)
			}
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			res.LoadAvg1, _ = strconv.ParseFloat(fields[0], 64)
		}
		if len(fields) > 1 {
			res.LoadAvg5, _ = strconv.ParseFloat(fields[1], 64)
		}
	}
	extSample := sampleHostExtendedMetrics()
	res.CPUPercent = extSample.CPUPercent
	if res.LoadAvg5 == 0 {
		res.LoadAvg5 = extSample.Load5m
	}
	res.NetRxBps = extSample.NetRxBps
	res.NetTxBps = extSample.NetTxBps
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB uint64
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fmt.Sscanf(line, "MemTotal: %d kB", &totalKB)
			} else if strings.HasPrefix(line, "MemAvailable:") {
				fmt.Sscanf(line, "MemAvailable: %d kB", &availKB)
			}
		}
		res.MemTotalMB = totalKB / 1024
		if totalKB >= availKB {
			res.MemUsedMB = (totalKB - availKB) / 1024
		}
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		res.DiskTotalGB = total / (1024 * 1024 * 1024)
		if total >= free {
			res.DiskUsedGB = (total - free) / (1024 * 1024 * 1024)
		}
	}

	for name, unit := range allowedServices {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
		cancel()
		state := strings.TrimSpace(string(out))
		if state == "" && err != nil {
			state = "inactive"
		}
		res.Services = append(res.Services, rpc.ServiceStatus{
			Name:   name,
			Active: state == "active",
			State:  state,
		})
	}
	sort.Slice(res.Services, func(i, j int) bool {
		return res.Services[i].Name < res.Services[j].Name
	})
	return res
}
