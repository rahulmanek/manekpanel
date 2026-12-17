package rules

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type Direction string

const (
	DirectionInbound  Direction = "inbound"
	DirectionOutbound Direction = "outbound"
)

type Decision string

const (
	DecisionAllow      Decision = "allow"
	DecisionBlock      Decision = "block_logged"
	DecisionQuarantine Decision = "quarantine"
	DecisionDiscard    Decision = "discard_logged"
)

type Condition struct {
	Field      string `json:"field"`
	Operator   string `json:"operator"`
	HeaderName string `json:"header_name,omitempty"`
	Value      string `json:"value"`
}

type Action struct {
	Type       string `json:"type"`
	HeaderName string `json:"header_name,omitempty"`
	Value      string `json:"value,omitempty"`
}

type Rule struct {
	ID         string      `json:"id"`
	MailboxID  string      `json:"mailbox_id,omitempty"`
	PolicyID   string      `json:"policy_id,omitempty"`
	PolicyName string      `json:"policy_name,omitempty"`
	Direction  Direction   `json:"direction"`
	Name       string      `json:"name"`
	Priority   int         `json:"priority"`
	MatchMode  string      `json:"match_mode,omitempty"` // "all" (default) or "any"
	Conditions []Condition `json:"conditions"`
	Actions    []Action    `json:"actions"`
	IsActive   bool        `json:"is_active"`
}

type MessageContext struct {
	Direction      Direction
	Sender         string
	Recipients     []string
	Subject        string
	Body           string
	Headers        map[string][]string
	AttachmentExts []string
	SizeBytes      int64
	SpamScore      float64
	ClientIP       string
}

type HeaderMod struct {
	Name  string
	Value string
}

type TraceStep struct {
	Order      int    `json:"order"`
	PolicyName string `json:"policy_name"`
	RuleID     string `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	Matched    bool   `json:"matched"`
	Action     string `json:"action,omitempty"`
	Stopped    bool   `json:"stopped"`
	Reason     string `json:"reason,omitempty"`
}

type EvalResult struct {
	Decision          Decision    `json:"decision"`
	MatchedRuleID     string      `json:"matched_rule_id"`
	MatchedRuleName   string      `json:"matched_rule_name"`
	MatchedPolicyName string      `json:"matched_policy_name"`
	Reason            string      `json:"reason"`
	SubjectPrefix     string      `json:"subject_prefix,omitempty"`
	AddHeaders        []HeaderMod `json:"add_headers,omitempty"`
	AddRecipients     []string    `json:"add_recipients,omitempty"`
	WebhookURLs       []string    `json:"webhook_urls,omitempty"`
	Trace             []TraceStep `json:"trace"`
}

// Evaluate applies active rules for msg.Direction in slice order.
func Evaluate(allRules []Rule, msg MessageContext) EvalResult {
	res := EvalResult{Decision: DecisionAllow, Trace: []TraceStep{}}

	order := 0
	for _, r := range allRules {
		if !r.IsActive || r.Direction != msg.Direction {
			continue
		}
		order++
		policyLabel := r.PolicyName
		if policyLabel == "" {
			policyLabel = "Account Rule"
		}
		if !matchesRule(r, msg) {
			res.Trace = append(res.Trace, TraceStep{
				Order:      order,
				PolicyName: policyLabel,
				RuleID:     r.ID,
				RuleName:   r.Name,
				Matched:    false,
			})
			continue
		}

		if res.MatchedRuleID == "" {
			res.MatchedRuleID = r.ID
			res.MatchedRuleName = r.Name
			res.MatchedPolicyName = policyLabel
		}

		terminal := false
		actionLabel := ""
		for _, act := range r.Actions {
			actionLabel = act.Type
			switch act.Type {
			case "block_logged":
				res.Decision = DecisionBlock
				res.MatchedRuleID = r.ID
				res.MatchedRuleName = r.Name
				res.MatchedPolicyName = policyLabel
				res.Reason = firstNonEmpty(act.Value, fmt.Sprintf("Blocked by %s rule %q (%s)", msg.Direction, r.Name, policyLabel))
				terminal = true
			case "quarantine":
				res.Decision = DecisionQuarantine
				res.MatchedRuleID = r.ID
				res.MatchedRuleName = r.Name
				res.MatchedPolicyName = policyLabel
				res.Reason = firstNonEmpty(act.Value, fmt.Sprintf("Quarantined by %s rule %q (%s)", msg.Direction, r.Name, policyLabel))
				terminal = true
			case "discard_logged":
				res.Decision = DecisionDiscard
				res.MatchedRuleID = r.ID
				res.MatchedRuleName = r.Name
				res.MatchedPolicyName = policyLabel
				res.Reason = firstNonEmpty(act.Value, fmt.Sprintf("Discarded by %s rule %q (%s)", msg.Direction, r.Name, policyLabel))
				terminal = true
			case "allow":
				res.Decision = DecisionAllow
				res.MatchedRuleID = r.ID
				res.MatchedRuleName = r.Name
				res.MatchedPolicyName = policyLabel
				res.Reason = firstNonEmpty(act.Value, fmt.Sprintf("Allowed by %s rule %q (%s)", msg.Direction, r.Name, policyLabel))
				terminal = true
			case "tag_subject":
				if act.Value != "" {
					res.SubjectPrefix = act.Value
				}
			case "add_header":
				if act.HeaderName != "" {
					res.AddHeaders = append(res.AddHeaders, HeaderMod{Name: act.HeaderName, Value: act.Value})
				}
			case "redirect", "auto_bcc", "forward":
				for _, part := range strings.Split(act.Value, ",") {
					if addr := strings.TrimSpace(part); addr != "" {
						res.AddRecipients = append(res.AddRecipients, addr)
					}
				}
			case "webhook":
				if act.Value != "" {
					res.WebhookURLs = append(res.WebhookURLs, act.Value)
				}
			}
		}

		res.Trace = append(res.Trace, TraceStep{
			Order:      order,
			PolicyName: policyLabel,
			RuleID:     r.ID,
			RuleName:   r.Name,
			Matched:    true,
			Action:     actionLabel,
			Stopped:    terminal,
			Reason:     res.Reason,
		})

		if terminal {
			return res
		}
	}
	return res
}

func matchesRule(r Rule, msg MessageContext) bool {
	if len(r.Conditions) == 0 {
		return false
	}
	anyMode := strings.EqualFold(r.MatchMode, "any")
	for _, c := range r.Conditions {
		ok := matchesCondition(c, msg)
		if anyMode && ok {
			return true
		}
		if !anyMode && !ok {
			return false
		}
	}
	return !anyMode
}

func matchesCondition(c Condition, msg MessageContext) bool {
	if c.Field == "all_messages" {
		return true
	}
	target := strings.TrimSpace(c.Value)

	switch c.Field {
	case "sender":
		return evalStringOp(c.Operator, msg.Sender, target)
	case "sender_domain":
		return evalStringOp(c.Operator, emailDomain(msg.Sender), target)
	case "recipient", "to_addr":
		return evalAnyStringOp(c.Operator, msg.Recipients, target)
	case "recipient_domain":
		domains := make([]string, 0, len(msg.Recipients))
		for _, rcpt := range msg.Recipients {
			domains = append(domains, emailDomain(rcpt))
		}
		return evalAnyStringOp(c.Operator, domains, target)
	case "subject":
		return evalStringOp(c.Operator, msg.Subject, target)
	case "reply_to":
		return evalAnyStringOp(c.Operator, lookupHeaderCI(msg.Headers, "Reply-To"), target)
	case "body":
		return evalStringOp(c.Operator, msg.Body, target)
	case "header":
		if strings.TrimSpace(c.HeaderName) == "" {
			var allVals []string
			for _, vals := range msg.Headers {
				allVals = append(allVals, vals...)
			}
			return evalAnyStringOp(c.Operator, allVals, target)
		}
		vals := lookupHeaderCI(msg.Headers, c.HeaderName)
		return evalAnyStringOp(c.Operator, vals, target)
	case "attachment_ext":
		normExts := make([]string, 0, len(msg.AttachmentExts))
		for _, ext := range msg.AttachmentExts {
			normExts = append(normExts, strings.TrimPrefix(strings.ToLower(ext), "."))
		}
		return evalAnyStringOp(c.Operator, normExts, strings.TrimPrefix(strings.ToLower(target), "."))
	case "size_bytes":
		threshold, err := strconv.ParseInt(target, 10, 64)
		if err != nil {
			return false
		}
		return evalNumOp(c.Operator, float64(msg.SizeBytes), float64(threshold))
	case "spam_score":
		threshold, err := strconv.ParseFloat(target, 64)
		if err != nil {
			return false
		}
		return evalNumOp(c.Operator, msg.SpamScore, threshold)
	case "client_ip":
		return evalIPOp(c.Operator, msg.ClientIP, target)
	default:
		return false
	}
}

func evalAnyStringOp(op string, candidates []string, pattern string) bool {
	if isNegativeOp(op) {
		for _, cand := range candidates {
			if !evalStringOp(op, cand, pattern) {
				return false
			}
		}
		return len(candidates) > 0
	}
	for _, cand := range candidates {
		if evalStringOp(op, cand, pattern) {
			return true
		}
	}
	return false
}

func isNegativeOp(op string) bool {
	switch op {
	case "not_equals", "not_contains", "not_begins_with", "not_ends_with", "not_regex":
		return true
	default:
		return false
	}
}

func evalStringOp(op, actual, pattern string) bool {
	a := strings.ToLower(strings.TrimSpace(actual))
	if op != "regex" && op != "not_regex" && strings.Contains(pattern, ",") {
		parts := strings.Split(pattern, ",")
		neg := isNegativeOp(op)
		for _, part := range parts {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			m := evalSingleStringOp(op, actual, a, p)
			if neg && !m {
				return false
			}
			if !neg && m {
				return true
			}
		}
		return neg
	}
	return evalSingleStringOp(op, actual, a, strings.TrimSpace(pattern))
}

func evalSingleStringOp(op, rawActual, a, rawPattern string) bool {
	p := strings.ToLower(rawPattern)
	switch op {
	case "equals":
		return a == p
	case "not_equals":
		return a != p
	case "contains":
		return strings.Contains(a, p)
	case "not_contains":
		return !strings.Contains(a, p)
	case "begins_with":
		return strings.HasPrefix(a, p)
	case "not_begins_with":
		return !strings.HasPrefix(a, p)
	case "ends_with":
		return strings.HasSuffix(a, p)
	case "not_ends_with":
		return !strings.HasSuffix(a, p)
	case "wildcard":
		ok, _ := filepath.Match(p, a)
		return ok
	case "regex":
		re, err := regexp.Compile("(?i)" + rawPattern)
		if err != nil {
			return false
		}
		return re.MatchString(rawActual)
	case "not_regex":
		re, err := regexp.Compile("(?i)" + rawPattern)
		if err != nil {
			return false
		}
		return !re.MatchString(rawActual)
	default:
		return false
	}
}

func evalNumOp(op string, actual, threshold float64) bool {
	switch op {
	case "gt":
		return actual > threshold
	case "gte":
		return actual >= threshold
	case "lt":
		return actual < threshold
	case "lte":
		return actual <= threshold
	default:
		return false
	}
}

func evalIPOp(op, actualIP, pattern string) bool {
	ip := net.ParseIP(strings.TrimSpace(actualIP))
	if ip == nil {
		return false
	}
	parts := strings.Split(pattern, ",")
	matched := false
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(p); err == nil {
			if cidr.Contains(ip) {
				matched = true
				break
			}
			continue
		}
		if targetIP := net.ParseIP(p); targetIP != nil && targetIP.Equal(ip) {
			matched = true
			break
		}
	}
	if op == "not_equals" || op == "not_cidr" {
		return !matched
	}
	return matched
}

func emailDomain(addr string) string {
	addr = strings.TrimSpace(addr)
	if idx := strings.LastIndex(addr, "@"); idx >= 0 && idx+1 < len(addr) {
		return strings.ToLower(strings.Trim(addr[idx+1:], "> "))
	}
	return ""
}

func lookupHeaderCI(headers map[string][]string, name string) []string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
