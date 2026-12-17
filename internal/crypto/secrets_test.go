package crypto

import (
	"bytes"
	"testing"
)

func TestBoxEncryptDecryptAndHMAC(t *testing.T) {
	box, err := NewEphemeralBox()
	if err != nil {
		t.Fatalf("NewEphemeralBox: %v", err)
	}

	secret := []byte("xkeysib-super-secret-brevo-key")
	ct, err := box.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct, secret) {
		t.Fatal("ciphertext must differ from plaintext")
	}
	pt, err := box.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(pt, secret) {
		t.Fatalf("got %q want %q", pt, secret)
	}

	sig := box.SignToken("release:123")
	if !box.VerifyToken("release:123", sig) {
		t.Fatal("expected valid signature")
	}
	if box.VerifyToken("release:999", sig) {
		t.Fatal("expected tampered payload to fail")
	}
}
