package auth

import (
	"strings"
	"testing"
)

func TestEncodeQRMatrix(t *testing.T) {
	// Verify standard short and TOTP-sized URIs produce valid square matrices with finder patterns and valid BCH format bits.
	shortGrid, err := EncodeQRMatrix("Hello, world!")
	if err != nil {
		t.Fatalf("EncodeQRMatrix short: %v", err)
	}
	if len(shortGrid) != 21 || len(shortGrid[0]) != 21 {
		t.Fatalf("expected 21x21 V1 QR for 13 bytes, got %dx%d", len(shortGrid), len(shortGrid[0]))
	}

	_, otpURL, err := GenerateTOTPSecret("ManekPanel", "admin@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	grid, err := EncodeQRMatrix(otpURL)
	if err != nil {
		t.Fatalf("EncodeQRMatrix otpauth: %v", err)
	}
	n := len(grid)
	if n < 25 || len(grid[0]) != n {
		t.Fatalf("unexpected matrix size %d", n)
	}
	// Check top-left, top-right, bottom-left 7x7 finder corners and dark module at (8, n-8).
	for _, corner := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		ox, oy := corner[0], corner[1]
		if !grid[oy][ox] || !grid[oy+3][ox+3] || grid[oy+1][ox+1] {
			t.Fatalf("finder pattern malformed at (%d,%d)", ox, oy)
		}
	}
	if !grid[n-8][8] {
		t.Fatal("dark module missing at (8, n-8)")
	}
	if formatInfoBits(0) != 0x77c4 {
		t.Fatalf("expected ISO-18004 EC-L mask-0 format bits 0x77c4, got 0x%x", formatInfoBits(0))
	}
	// Check BCH(15,5) format bits are valid against generator 0b10100110111 for mask 0..7.
	for m := 0; m < 8; m++ {
		raw := formatInfoBits(m) ^ 0b101010000010010
		rem := raw
		const gen = 0b10100110111
		for i := 14; i >= 10; i-- {
			if (rem>>i)&1 != 0 {
				rem ^= gen << (i - 10)
			}
		}
		if rem != 0 {
			t.Fatalf("format BCH syndrome non-zero for mask %d: %d", m, rem)
		}
	}
	// Long TOTP URI exceeding 130 bytes (hits V7+ version bits).
	longGrid, err := EncodeQRMatrix(otpURL + "&extra=" + strings.Repeat("x", 90))
	if err != nil {
		t.Fatalf("EncodeQRMatrix long: %v", err)
	}
	if len(longGrid) < 45 {
		t.Fatalf("expected Version 7+ (>=45x45) for long URI, got %d", len(longGrid))
	}
}
