package main

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cpuSample struct {
	total uint64
	idle  uint64
	valid bool
}

type netSample struct {
	rxBytes uint64
	txBytes uint64
	at      time.Time
	valid   bool
}

var hostMetricsSampler = struct {
	mu      sync.Mutex
	prevCPU cpuSample
	prevNet netSample
}{}

type hostExtendedSample struct {
	CPUPercent float64
	Load5m     float64
	NetRxBps   int64
	NetTxBps   int64
}

func sampleHostExtendedMetrics() hostExtendedSample {
	out := hostExtendedSample{}
	out.Load5m = parseLoad5FromProc("/proc/loadavg")

	cpuNow, okCPU := parseProcStatCPU("/proc/stat")
	rxNow, txNow, okNet := parseProcNetDev("/proc/net/dev")
	now := time.Now()

	hostMetricsSampler.mu.Lock()
	defer hostMetricsSampler.mu.Unlock()

	if okCPU {
		if hostMetricsSampler.prevCPU.valid && cpuNow.total > hostMetricsSampler.prevCPU.total {
			totalDelta := cpuNow.total - hostMetricsSampler.prevCPU.total
			idleDelta := uint64(0)
			if cpuNow.idle >= hostMetricsSampler.prevCPU.idle {
				idleDelta = cpuNow.idle - hostMetricsSampler.prevCPU.idle
			}
			if totalDelta > 0 {
				busy := float64(totalDelta-idleDelta) * 100.0 / float64(totalDelta)
				if busy < 0 {
					busy = 0
				} else if busy > 100 {
					busy = 100
				}
				out.CPUPercent = busy
			}
		}
		hostMetricsSampler.prevCPU = cpuNow
	}

	if okNet {
		if hostMetricsSampler.prevNet.valid {
			dt := now.Sub(hostMetricsSampler.prevNet.at).Seconds()
			if dt >= 0.5 && rxNow >= hostMetricsSampler.prevNet.rxBytes && txNow >= hostMetricsSampler.prevNet.txBytes {
				out.NetRxBps = int64(float64(rxNow-hostMetricsSampler.prevNet.rxBytes) / dt)
				out.NetTxBps = int64(float64(txNow-hostMetricsSampler.prevNet.txBytes) / dt)
			}
		}
		hostMetricsSampler.prevNet = netSample{
			rxBytes: rxNow,
			txBytes: txNow,
			at:      now,
			valid:   true,
		}
	}

	return out
}

func parseLoad5FromProc(path string) float64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	return parseLoad5Content(string(raw))
}

func parseLoad5Content(content string) float64 {
	fields := strings.Fields(content)
	if len(fields) < 2 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[1], 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func parseProcStatCPU(path string) (cpuSample, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return cpuSample{}, false
	}
	return parseProcStatCPUContent(string(raw))
}

func parseProcStatCPUContent(content string) (cpuSample, bool) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuSample{}, false
		}
		var total uint64
		var idle uint64
		for i, f := range fields[1:] {
			val, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuSample{}, false
			}
			total += val
			// fields[4] is idle (index 3 in fields[1:]), fields[5] is iowait (index 4 in fields[1:])
			if i == 3 || i == 4 {
				idle += val
			}
		}
		return cpuSample{total: total, idle: idle, valid: total > 0}, total > 0
	}
	return cpuSample{}, false
}

func parseProcNetDev(path string) (uint64, uint64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	return parseProcNetDevContent(string(raw))
}

func parseProcNetDevContent(content string) (uint64, uint64, bool) {
	var rxTotal, txTotal uint64
	found := false
	for _, line := range strings.Split(content, "\n") {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "" || iface == "lo" || strings.HasPrefix(iface, "lo:") {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 10 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rxTotal += rx
		txTotal += tx
		found = true
	}
	return rxTotal, txTotal, found
}
