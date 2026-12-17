package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ValidatePasswordLength checks the minimum character length and bcrypt's 72-byte limit.
func ValidatePasswordLength(pw string) error {
	if len(pw) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len([]byte(pw)) > 72 {
		return errors.New("password must not exceed 72 bytes")
	}
	return nil
}

// HashPassword hashes a plaintext password with bcrypt cost 12.
func HashPassword(pw string) (string, error) {
	if len([]byte(pw)) > 72 {
		return "", errors.New("password must not exceed 72 bytes")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// VerifyPassword verifies a plaintext password against a bcrypt hash.
func VerifyPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// GenerateTOTPSecret returns a random base32 secret and otpauth provisioning URL.
func GenerateTOTPSecret(issuer, account string) (secret string, otpAuthURL string, err error) {
	raw := make([]byte, 20)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	u := url.URL{
		Scheme: "otpauth",
		Host:   "totp",
		Path:   fmt.Sprintf("/%s:%s", url.PathEscape(issuer), url.PathEscape(account)),
	}
	q := u.Query()
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("digits", "6")
	q.Set("period", "30")
	u.RawQuery = q.Encode()
	return secret, u.String(), nil
}

// VerifyTOTP checks a 6-digit RFC 6238 code allowing +-1 time step (30s) clock drift.
func VerifyTOTP(secret, code string, now time.Time) bool {
	ok, _ := VerifyTOTPWithStep(secret, code, now)
	return ok
}

// VerifyTOTPWithStep verifies a 6-digit RFC 6238 code allowing +-1 time step (30s) drift
// and returns the matched counter step so callers can prevent replay attacks.
func VerifyTOTPWithStep(secret, code string, now time.Time) (bool, int64) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false, 0
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return false, 0
	}
	step := now.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		candidate := step + offset
		if candidate < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(candidate))), []byte(code)) == 1 {
			return true, candidate
		}
	}
	return false, 0
}

func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (int(sum[off])&0x7f)<<24 |
		(int(sum[off+1])&0xff)<<16 |
		(int(sum[off+2])&0xff)<<8 |
		(int(sum[off+3]) & 0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}
