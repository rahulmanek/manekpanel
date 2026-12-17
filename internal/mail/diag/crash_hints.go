package diag

import "strings"

// Diagnosis holds a plain-English explanation of an SMTP/delivery problem and where to fix it in the panel.
type Diagnosis struct {
	Summary    string `json:"summary"`
	ActionHint string `json:"action_hint"`
	ActionTab  string `json:"action_tab,omitempty"` // relays | domains | queue | mailboxes | system
}

// ExplainSMTP translates raw SMTP codes, delivery messages, and network errors into plain-English advice.
func ExplainSMTP(smtpCode int, enhancedCode, rawMsg string) Diagnosis {
	msg := strings.ToLower(strings.TrimSpace(rawMsg))
	enh := strings.TrimSpace(enhancedCode)

	switch {
	case strings.Contains(msg, "ipv6autherror") ||
		(strings.Contains(msg, "ipv6") && (strings.Contains(msg, "ptr") || strings.Contains(msg, "authentication"))) ||
		strings.Contains(msg, "network is unreachable") && strings.Contains(msg, ":"):
		return Diagnosis{
			Summary:    "The remote mail server rejected IPv6 because this server's IPv6 address has no matching reverse DNS (PTR) record.",
			ActionHint: "Enable IPv4-Only Outbound in Outbound Relays → Direct IP Settings, or add an IPv6 PTR and AAAA record in your VPS panel.",
			ActionTab:  "relays",
		}

	case strings.Contains(msg, "connection timed out") ||
		strings.Contains(msg, "connect timeout") ||
		strings.Contains(msg, "connect-error") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "i/o timeout") ||
		strings.Contains(msg, "port 25"):
		return Diagnosis{
			Summary:    "Could not connect to the remote mail server on outbound Port 25 (blocked by VPS firewall or remote host unreachable).",
			ActionHint: "Route this domain/mailbox through an Outbound Relay (Brevo, Mailjet, SES, etc.) in Outbound Relays, or ask your VPS provider to open outbound Port 25.",
			ActionTab:  "relays",
		}

	case strings.Contains(msg, "5.7.26") ||
		strings.Contains(msg, "unauthenticated email") ||
		(strings.Contains(msg, "dmarc") && (strings.Contains(msg, "fail") || strings.Contains(msg, "reject"))) ||
		(strings.Contains(msg, "spf") && strings.Contains(msg, "fail")) ||
		(strings.Contains(msg, "dkim") && strings.Contains(msg, "fail")):
		return Diagnosis{
			Summary:    "The remote server rejected the message because SPF, DKIM, or DMARC verification failed.",
			ActionHint: "Open Domains & DNS, run Live DNS Check, and publish or verify the SPF, DKIM, and DMARC records.",
			ActionTab:  "domains",
		}

	case strings.Contains(msg, "ptr") ||
		strings.Contains(msg, "reverse dns") ||
		strings.Contains(msg, "rdns") ||
		strings.Contains(msg, "client host rejected"):
		return Diagnosis{
			Summary:    "The remote server rejected this IP because its reverse DNS (PTR) record is missing or does not match the server's mail hostname.",
			ActionHint: "Check that your server's IPv4 PTR and A records match in Outbound Relays → Direct IP Settings or your VPS network panel.",
			ActionTab:  "relays",
		}

	case smtpCode == 550 && (strings.Contains(enh, "5.1.1") ||
		strings.Contains(msg, "5.1.1") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "no such user") ||
		strings.Contains(msg, "user unknown") ||
		strings.Contains(msg, "recipient address rejected")):
		return Diagnosis{
			Summary:    "The destination email address does not exist or is disabled on the recipient's server.",
			ActionHint: "Double-check the recipient address spelling; no server DNS/relay change is needed.",
		}

	case smtpCode == 535 || strings.Contains(msg, "authentication failed") || strings.Contains(msg, "bad credentials"):
		return Diagnosis{
			Summary:    "SMTP relay login failed (invalid username or API/SMTP password).",
			ActionHint: "Update the SMTP username and password/key in Outbound Relays.",
			ActionTab:  "relays",
		}

	case strings.Contains(msg, "spamhaus") ||
		strings.Contains(msg, "block list") ||
		strings.Contains(msg, "blacklist") ||
		strings.Contains(msg, "rbl") ||
		strings.Contains(msg, "reputation"):
		return Diagnosis{
			Summary:    "The remote server blocked the message due to sending IP or domain reputation (RBL/blocklist).",
			ActionHint: "Route outbound mail through an Outbound Relay (such as Brevo, SES, or Postmark) while requesting IP delisting.",
			ActionTab:  "relays",
		}

	case smtpCode >= 400 && smtpCode < 500 ||
		strings.Contains(msg, "greylist") ||
		strings.Contains(msg, "try again later") ||
		strings.Contains(msg, "too many messages") ||
		strings.Contains(msg, "rate limit"):
		return Diagnosis{
			Summary:    "Temporary deferral (4xx) — the remote server asked us to try again later.",
			ActionHint: "No action needed yet; the message remains in the Mail Queue and will retry automatically.",
			ActionTab:  "queue",
		}

	case strings.Contains(msg, "tls") && (strings.Contains(msg, "certificate") || strings.Contains(msg, "handshake") || strings.Contains(msg, "mta-sts")):
		return Diagnosis{
			Summary:    "TLS handshake or MTA-STS certificate check failed with the remote mail server.",
			ActionHint: "Check your SSL certificate status in Websites & SSL, or review the remote MTA-STS error details below.",
			ActionTab:  "queue",
		}

	case smtpCode >= 500:
		return Diagnosis{
			Summary:    "The remote server permanently rejected the email (5xx error) and bounced it back to the sender.",
			ActionHint: "Check the remote server's reply below to see if the rejection is due to IP reputation, recipient policy, or message content.",
		}

	default:
		return Diagnosis{}
	}
}
