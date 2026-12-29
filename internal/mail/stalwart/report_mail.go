package stalwart

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func isLoopbackSMTPHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// SendSystemReport dispatches a scheduled analytics report over Stalwart's SMTP submission pipeline,
// negotiating STARTTLS (allowing hostname certs when dialed via loopback) and authenticating with adminKey.
func (c *Client) SendSystemReport(from, to, subject, bodyMIME string, body []byte, attachName, attachMIME string, attachment []byte) error {
	if c == nil || strings.TrimSpace(c.smtpAddr) == "" {
		return errors.New("stalwart SMTP endpoint is not configured")
	}
	fromAddr, err := mail.ParseAddress(sanitizeHeaderValue(from))
	if err != nil {
		return fmt.Errorf("invalid sender address: %w", err)
	}
	toAddr, err := mail.ParseAddress(sanitizeHeaderValue(to))
	if err != nil {
		return fmt.Errorf("invalid recipient address: %w", err)
	}
	cleanSubj := sanitizeHeaderValue(subject)
	cleanAttach := sanitizeHeaderValue(strings.ReplaceAll(attachName, `"`, ""))

	host, _, splitErr := net.SplitHostPort(strings.TrimSpace(c.smtpAddr))
	if splitErr != nil || host == "" {
		host = strings.TrimSpace(c.smtpAddr)
	}

	envFrom := fromAddr.Address
	authUser, authPass, hasCreds := strings.Cut(strings.TrimSpace(c.adminKey), ":")
	authUser = strings.TrimSpace(authUser)
	if hasCreds && authUser != "" && strings.Contains(authUser, "@") {
		// Satisfy Stalwart MtaStageAuth must_match_sender when authenticated as a scoped email user.
		envFrom = authUser
	}

	var buf bytes.Buffer
	buf.WriteString(fmt.Sprintf("From: ManekPanel Reports <%s>\r\n", envFrom))
	buf.WriteString(fmt.Sprintf("To: %s\r\n", toAddr.String()))
	buf.WriteString(fmt.Sprintf("Subject: %s\r\n", cleanSubj))
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Auto-Submitted: auto-generated\r\n")

	if len(attachment) == 0 {
		if bodyMIME == "" {
			bodyMIME = "text/html; charset=UTF-8"
		}
		buf.WriteString(fmt.Sprintf("Content-Type: %s\r\n", sanitizeHeaderValue(bodyMIME)))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		buf.WriteString(wrapBase64(body))
	} else {
		var rnd [12]byte
		_, _ = rand.Read(rnd[:])
		boundary := "manekpanel-rpt-" + hex.EncodeToString(rnd[:])
		buf.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary))

		buf.WriteString(fmt.Sprintf("--%s\r\n", boundary))
		if bodyMIME == "" {
			bodyMIME = "text/plain; charset=UTF-8"
		}
		buf.WriteString(fmt.Sprintf("Content-Type: %s\r\n", sanitizeHeaderValue(bodyMIME)))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		buf.WriteString(wrapBase64(body))

		buf.WriteString(fmt.Sprintf("\r\n--%s\r\n", boundary))
		if attachMIME == "" {
			attachMIME = "application/octet-stream"
		}
		buf.WriteString(fmt.Sprintf("Content-Type: %s; name=%q\r\n", sanitizeHeaderValue(attachMIME), cleanAttach))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		buf.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=%q\r\n\r\n", cleanAttach))
		buf.WriteString(wrapBase64(attachment))
		buf.WriteString(fmt.Sprintf("\r\n--%s--\r\n", boundary))
	}

	conn, err := net.DialTimeout("tcp", c.smtpAddr, 15*time.Second)
	if err != nil {
		return err
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() {
		_ = cl.Close()
	}()

	ehloHost := "localhost"
	if at := strings.LastIndex(envFrom, "@"); at > 0 && at+1 < len(envFrom) {
		ehloHost = envFrom[at+1:]
	}
	if err := cl.Hello(ehloHost); err != nil {
		return err
	}
	if hasTLS, _ := cl.Extension("STARTTLS"); hasTLS {
		if err := cl.StartTLS(&tls.Config{
			ServerName:         host,
			InsecureSkipVerify: isLoopbackSMTPHost(host),
		}); err != nil {
			return fmt.Errorf("submission STARTTLS: %w", err)
		}
	}
	if hasAuth, _ := cl.Extension("AUTH"); hasAuth && hasCreds && authUser != "" && authPass != "" {
		if err := cl.Auth(smtp.PlainAuth("", authUser, authPass, host)); err != nil {
			return fmt.Errorf("submission AUTH: %w", err)
		}
	}
	if err := cl.Mail(envFrom); err != nil {
		return err
	}
	if err := cl.Rcpt(toAddr.Address); err != nil {
		return err
	}
	wc, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write(buf.Bytes()); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func wrapBase64(b []byte) string {
	enc := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for i := 0; i < len(enc); i += 76 {
		end := i + 76
		if end > len(enc) {
			end = len(enc)
		}
		out.WriteString(enc[i:end])
		out.WriteString("\r\n")
	}
	return out.String()
}
