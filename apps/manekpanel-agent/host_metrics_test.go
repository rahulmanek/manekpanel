package main

import "testing"

func TestHostMetricsParsers(t *testing.T) {
	stat := "cpu  1000 50 300 8000 200 10 20 0 0 0\ncpu0 500 25 150 4000 100 5 10 0 0 0\n"
	s, ok := parseProcStatCPUContent(stat)
	if !ok {
		t.Fatalf("expected parseProcStatCPUContent to succeed")
	}
	// total = 1000+50+300+8000+200+10+20 = 9580, idle = 8000+200 = 8200
	if s.total != 9580 || s.idle != 8200 {
		t.Fatalf("unexpected cpu totals: total=%d idle=%d", s.total, s.idle)
	}

	netDev := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 123456 100 0 0 0 0 0 0 123456 100 0 0 0 0 0 0\n" +
		"  eth0: 5000000 4000 0 0 0 0 0 0 9000000 7000 0 0 0 0 0 0\n" +
		"  wg0: 250000 200 0 0 0 0 0 0 100000 80 0 0 0 0 0 0\n"
	rx, tx, okNet := parseProcNetDevContent(netDev)
	if !okNet || rx != 5250000 || tx != 9100000 {
		t.Fatalf("expected rx=5250000 tx=9100000 (excluding lo), got rx=%d tx=%d ok=%v", rx, tx, okNet)
	}

	if l5 := parseLoad5Content("0.42 0.78 0.65 2/210 12345\n"); l5 != 0.78 {
		t.Fatalf("expected load5=0.78, got %v", l5)
	}
}
