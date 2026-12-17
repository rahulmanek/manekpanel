package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordAndTOTP(t *testing.T) {
	h, err := HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(h, "CorrectHorseBatteryStaple!") {
		t.Fatal("expected password match")
	}
	if VerifyPassword(h, "wrong") {
		t.Fatal("expected password mismatch")
	}

	secret, otpURL, err := GenerateTOTPSecret("ManekPanel", "owner@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if secret == "" || otpURL == "" {
		t.Fatal("expected non-empty secret and url")
	}

	// Deterministic check with RFC 6238 vector secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	testSecret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	ts := time.Unix(59, 0)
	if !VerifyTOTP(testSecret, "287082", ts) {
		t.Fatal("expected RFC 6238 vector at t=59 to equal 287082")
	}
	if VerifyTOTP(testSecret, "000000", ts) {
		t.Fatal("expected wrong code to fail")
	}

	okStep, step := VerifyTOTPWithStep(testSecret, "287082", ts)
	if !okStep || step != 1 {
		t.Fatalf("expected RFC 6238 step=1 at t=59, got ok=%v step=%d", okStep, step)
	}

	if err := ValidatePasswordLength("short"); err == nil {
		t.Fatal("expected <8 byte password to fail")
	}
	long73 := strings.Repeat("A", 73)
	if err := ValidatePasswordLength(long73); err == nil {
		t.Fatal("expected >72 byte password to fail")
	}
	if _, err := HashPassword(long73); err == nil {
		t.Fatal("expected HashPassword to reject >72 byte password instead of truncating")
	}
	if err := ValidatePasswordLength(strings.Repeat("B", 72)); err != nil {
		t.Fatalf("expected 72-byte password to pass: %v", err)
	}
}
