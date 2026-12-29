package hooks

import "strings"

// AuthResults holds normalized SPF, DKIM, and DMARC evaluation outcomes
// extracted strictly from observed message headers (empty when not evaluated).
type AuthResults struct {
	SPF   string
	DKIM  string
	DMARC string
}

// ExtractAuthResults inspects standard Authentication-Results,
// ARC-Authentication-Results, and Received-SPF headers without guessing
// missing values.
func ExtractAuthResults(headers map[string][]string) AuthResults {
	var out AuthResults
	for rawName, vals := range headers {
		name := strings.ToLower(strings.TrimSpace(rawName))
		for _, v := range vals {
			val := strings.ToLower(v)
			switch name {
			case "authentication-results", "arc-authentication-results":
				if out.SPF == "" {
					out.SPF = extractAuthToken(val, "spf=")
				}
				if out.DKIM == "" {
					out.DKIM = extractAuthToken(val, "dkim=")
				}
				if out.DMARC == "" {
					out.DMARC = extractAuthToken(val, "dmarc=")
				}
			case "received-spf":
				if out.SPF == "" {
					out.SPF = normalizeAuthVerdict(firstWord(val))
				}
			}
		}
	}
	return out
}

func extractAuthToken(lowerHeader, prefix string) string {
	idx := strings.Index(lowerHeader, prefix)
	for idx >= 0 {
		if idx == 0 || !isIdentChar(lowerHeader[idx-1]) {
			rest := lowerHeader[idx+len(prefix):]
			return normalizeAuthVerdict(firstWord(rest))
		}
		next := strings.Index(lowerHeader[idx+len(prefix):], prefix)
		if next < 0 {
			break
		}
		idx = idx + len(prefix) + next
	}
	return ""
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func firstWord(s string) string {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) {
		c := s[end]
		if c == ' ' || c == '\t' || c == ';' || c == '(' || c == '\r' || c == '\n' {
			break
		}
		end++
	}
	return s[:end]
}

func normalizeAuthVerdict(tok string) string {
	switch strings.ToLower(strings.TrimSpace(tok)) {
	case "pass":
		return "pass"
	case "fail", "hardfail":
		return "fail"
	case "softfail":
		return "softfail"
	case "neutral":
		return "neutral"
	case "none":
		return "none"
	case "temperror":
		return "temperror"
	case "permerror":
		return "permerror"
	case "bestguesspass":
		return "pass"
	default:
		return ""
	}
}
