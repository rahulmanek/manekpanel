package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rahulmanek/manekpanel/internal/db"
	"github.com/rahulmanek/manekpanel/internal/mail/diag"
)

// StalwartBatch mirrors Stalwart WebHook JSON POST payloads ({ "events": [...] }).
type StalwartBatch struct {
	Events []json.RawMessage `json:"events"`
}

// RawEvent represents a normalized Stalwart telemetry event extracted from flexible JSON keys.
type RawEvent struct {
	ID         string          `json:"id,omitempty"`
	CreatedAt  string          `json:"createdAt,omitempty"`
	Type       string          `json:"type"`
	QueueIDHex string          `json:"queue_id_hex,omitempty"`
	QueueIDDec string          `json:"queue_id_dec,omitempty"`
	QueueName  string          `json:"queue_name,omitempty"`
	From       string          `json:"from,omitempty"`
	To         []string        `json:"to,omitempty"`
	Recipient  string          `json:"recipient,omitempty"`
	Domain     string          `json:"domain,omitempty"`
	Hostname   string          `json:"hostname,omitempty"`
	HostList   []string        `json:"host_list,omitempty"`
	IPs        []string        `json:"ips,omitempty"`
	Code         int             `json:"code,omitempty"`
	EnhancedCode string          `json:"enhanced_code,omitempty"`
	Details      string          `json:"details,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	ElapsedMs  int             `json:"elapsed_ms,omitempty"`
	MessageID  string          `json:"message_id,omitempty"`
	NextRetry  string          `json:"next_retry,omitempty"`
	StrictTLS  bool            `json:"strict_tls,omitempty"`
	Raw        json.RawMessage `json:"raw"`
}

// FlowchartNode represents one step in the delivery timeline.
type FlowchartNode struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Subtitle  string `json:"subtitle"`
	Status    string `json:"status"` // ok | warn | error | pending | skipped
	Timestamp string `json:"timestamp,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// FlightFlowchart holds the delivery timeline steps and an optional error diagnosis.
type FlightFlowchart struct {
	Nodes     []FlowchartNode `json:"nodes"`
	Diagnosis *diag.Diagnosis `json:"diagnosis,omitempty"`
}

// ParseStalwartPayload parses either a `{ "events": [...] }` batch or a standalone event object.
func ParseStalwartPayload(body []byte) ([]RawEvent, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, nil
	}
	var batch StalwartBatch
	if err := json.Unmarshal(body, &batch); err == nil && len(batch.Events) > 0 {
		out := make([]RawEvent, 0, len(batch.Events))
		for _, raw := range batch.Events {
			ev, err := parseOneEvent(raw)
			if err == nil && ev.Type != "" {
				out = append(out, ev)
			}
		}
		return out, nil
	}
	ev, err := parseOneEvent(body)
	if err != nil {
		return nil, err
	}
	if ev.Type == "" {
		return nil, nil
	}
	return []RawEvent{ev}, nil
}

func parseOneEvent(raw json.RawMessage) (RawEvent, error) {
	var top map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		return RawEvent{}, err
	}
	// Stalwart v1.2+ telemetry nests queue/SMTP/network attributes inside top["data"]
	// while keeping id, createdAt, and type at the top level. Merge so both nested and
	// flat webhook schemas parse uniformly.
	m := top
	if data, ok := top["data"].(map[string]any); ok {
		merged := make(map[string]any, len(top)+len(data))
		for k, v := range data {
			merged[k] = v
		}
		for k, v := range top {
			if k != "data" {
				merged[k] = v
			}
		}
		m = merged
	}
	ev := RawEvent{
		ID:        strVal(m["id"]),
		CreatedAt: strVal(m["createdAt"]),
		Type:      strVal(m["type"]),
		QueueName: strVal(m["queueName"]),
		From:      strVal(m["from"]),
		Recipient: strings.ToLower(strings.TrimSpace(strVal(m["recipient"]))),
		Domain:    strings.ToLower(strings.TrimSpace(strVal(m["domain"]))),
		Reason:    strVal(m["reason"]),
		MessageID: strings.Trim(strings.TrimSpace(strVal(m["messageId"])), "<>"),
		NextRetry: strVal(m["nextRetry"]),
		StrictTLS: boolVal(m["strict"]),
		Raw:       raw,
	}
	if ev.Type == "" {
		ev.Type = strVal(m["event"])
	}
	ev.QueueIDHex, ev.QueueIDDec = NormalizeQueueID(m["queueId"])
	ev.To = strSlice(m["to"])
	if ev.Recipient == "" && len(ev.To) == 1 {
		ev.Recipient = ev.To[0]
	}
	hosts := strSlice(m["hostname"])
	if len(hosts) > 0 {
		ev.Hostname = hosts[0]
		ev.HostList = hosts
	}
	ev.IPs = strSlice(m["ip"])
	if len(ev.IPs) == 0 {
		ev.IPs = strSlice(m["remoteIp"])
	}
	ev.Code = intVal(m["code"])
	ev.Details = strVal(m["details"])
	ev.EnhancedCode = firstNonEmpty(strVal(m["enhancedCode"]), ParseEnhancedSMTPCode(ev.Details), ParseEnhancedSMTPCode(ev.Reason))
	if cb, ok := m["causedBy"].(map[string]any); ok {
		cbFields := cb
		if cbData, ok := cb["data"].(map[string]any); ok {
			cbFields = cbData
		}
		cbReason := firstNonEmpty(strVal(cbFields["reason"]), strVal(cb["reason"]))
		cbDetails := firstNonEmpty(strVal(cbFields["details"]), strVal(cb["details"]))
		cbBest := firstNonEmpty(cbReason, cbDetails)
		if ev.Reason == "" {
			ev.Reason = cbBest
		}
		if ev.Details == "" {
			ev.Details = cbBest
		} else if cbBest != "" && !strings.Contains(ev.Details, cbBest) {
			ev.Details = ev.Details + ": " + cbBest
		}
	}
	if ev.Details == "" {
		ev.Details = ev.Reason
	}
	ev.ElapsedMs = durationMsVal(m["elapsed"])
	return ev, nil
}

// NormalizeQueueID returns both lowercase hex and base-10 string forms of a Stalwart queueId.
func NormalizeQueueID(v any) (hexStr, decStr string) {
	switch x := v.(type) {
	case float64:
		u := uint64(x)
		return strconv.FormatUint(u, 16), strconv.FormatUint(u, 10)
	case json.Number:
		s := strings.TrimSpace(x.String())
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return strconv.FormatUint(u, 16), strconv.FormatUint(u, 10)
		}
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return "", ""
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return strconv.FormatUint(u, 16), strconv.FormatUint(u, 10)
		}
		if u, err := strconv.ParseUint(s, 16, 64); err == nil {
			return strings.ToLower(s), strconv.FormatUint(u, 10)
		}
		return strings.ToLower(s), s
	}
	return "", ""
}

// ComputeOverallStatus determines mail_ledger.final_status from all recipient rows.
func ComputeOverallStatus(rcpts []db.MailLedgerRecipient, routeUsed string) string {
	if len(rcpts) == 0 {
		return ""
	}
	var delivered, bounced, deferred, relayed, blocked, delivering, queued, spam int
	for _, r := range rcpts {
		switch r.Status {
		case "delivered":
			delivered++
		case "bounced":
			bounced++
		case "deferred":
			deferred++
		case "relayed":
			relayed++
		case "blocked", "quarantined", "discarded":
			blocked++
		case "delivering":
			delivering++
		case "spam_complaint":
			spam++
		default:
			queued++
		}
	}
	total := len(rcpts)
	if spam > 0 {
		return "spam_complaint"
	}
	if delivered == total {
		return "delivered"
	}
	if bounced == total {
		return "bounced"
	}
	if blocked == total {
		return "blocked"
	}
	if delivered > 0 && (bounced > 0 || deferred > 0 || blocked > 0) {
		return "partial"
	}
	if deferred > 0 {
		return "deferred"
	}
	if relayed > 0 && bounced == 0 {
		return "relayed"
	}
	if bounced > 0 && (queued > 0 || delivering > 0 || relayed > 0) {
		return "partial"
	}
	if delivering > 0 {
		return "delivering"
	}
	if routeUsed != "" && routeUsed != "direct" && relayed > 0 {
		return "relayed"
	}
	return "accepted"
}

// BuildFlowchart builds the delivery timeline and error diagnosis from stored ledger events.
func BuildFlowchart(entry db.MailLedger, events []db.MailEvent, recipients []db.MailLedgerRecipient) FlightFlowchart {
	isRelay := entry.RouteUsed != "" && entry.RouteUsed != "direct"
	isInbound := entry.Direction == "inbound"

	nodes := make([]FlowchartNode, 0, 7)

	// 1. Message submitted or received
	submitTitle := "Message Submitted"
	submitSub := fmt.Sprintf("%s → %s", entry.FromAddr, strings.Join(entry.ToAddrs, ", "))
	if isInbound {
		submitTitle = "Inbound Message Received"
	}
	nodes = append(nodes, FlowchartNode{
		Key:       "submitted",
		Title:     submitTitle,
		Subtitle:  submitSub,
		Status:    "ok",
		Timestamp: entry.CreatedAt.Format(time.RFC3339),
	})

	// 2. Rules, Quota & Route Gate
	gateStatus := "ok"
	gateSub := fmt.Sprintf("Policy checks passed · Route: %s", entry.RouteUsed)
	if entry.FinalStatus == "blocked" || entry.FinalStatus == "discarded" {
		gateStatus = "error"
		gateSub = firstNonEmpty(entry.Reason, "Blocked by panel policy")
	} else if entry.FinalStatus == "quarantined" {
		gateStatus = "warn"
		gateSub = firstNonEmpty(entry.Reason, "Held in Quarantine")
	}
	nodes = append(nodes, FlowchartNode{
		Key:      "policy_gate",
		Title:    "Panel Policy & Routing",
		Subtitle: gateSub,
		Status:   gateStatus,
	})

	// 3. Queue Assignment
	queueStatus := "ok"
	queueSub := "Queue ID: " + firstNonEmpty(entry.StalwartQueueID, "local/immediate")
	if gateStatus == "error" || gateStatus == "warn" {
		queueStatus = "skipped"
		queueSub = "Stopped before delivery queue"
	}
	nodes = append(nodes, FlowchartNode{
		Key:      "queued",
		Title:    "Queued in Mail Server",
		Subtitle: queueSub,
		Status:   queueStatus,
	})

	// Inspect mail_events for MX / Network / SMTP / Relay / DSN signals
	var mxHosts []string
	var mxIPs []string
	var tlsNote, netNote, netErr, smtpNote, relayNote, dsnNote string
	var netWarn, smtpErr, smtpWarn, hasDelivered, hasRelayed bool
	var maxElapsedMs int
	var primaryCode int
	var primaryDetail string

	for _, ev := range events {
		var det map[string]any
		_ = json.Unmarshal(ev.DetailJson, &det)
		evType := strVal(det["type"])
		if el := intVal(det["elapsed_ms"]); el > maxElapsedMs {
			maxElapsedMs = el
		}
		switch ev.Stage {
		case "mx_lookup":
			if ev.Status == "error" {
				netWarn = true
				netErr = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "MX DNS lookup failed")
			}
			if hs := strSlice(det["host_list"]); len(hs) > 0 {
				mxHosts = hs
			} else if h := strVal(det["hostname"]); h != "" {
				mxHosts = []string{h}
			}
			if ips := strSlice(det["ips"]); len(ips) > 0 {
				mxIPs = ips
			}
		case "mta_sts":
			if det["hostname"] != nil {
				tlsNote = "MTA-STS verified"
			}
		case "network_connect":
			if ev.Status == "error" || ev.Status == "deferred" {
				netWarn = true
				netErr = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "Connection attempt failed")
			} else {
				ips := strSlice(det["ips"])
				if len(ips) > 0 {
					netNote = fmt.Sprintf("Connected to %s", strings.Join(ips, ", "))
				} else {
					netNote = "TCP / STARTTLS connection established"
				}
			}
		case "smtp_transaction", "delivery_verdict":
			c := intVal(det["code"])
			d := firstNonEmpty(strVal(det["details"]), strVal(det["reason"]))
			if c > 0 {
				primaryCode = c
			}
			if d != "" && d != "Accepted" {
				primaryDetail = d
			}
			switch ev.Status {
			case "bounced", "error":
				smtpErr = true
				smtpNote = fmt.Sprintf("Rejected (%d): %s", c, d)
			case "deferred":
				smtpWarn = true
				smtpNote = fmt.Sprintf("Deferred (%d): %s", c, d)
			case "relayed":
				hasRelayed = true
				smtpNote = fmt.Sprintf("Handed off to relay (%s): 250 OK", entry.RouteUsed)
			case "delivered":
				hasDelivered = true
				smtpNote = firstNonEmpty(d, "Accepted by remote server (250 OK)")
			}
			if evType == "delivery.dsn-perm-fail" {
				dsnNote = "Bounce notification (DSN) sent to the sender"
			}
		case "dsn_bounce":
			dsnNote = firstNonEmpty(strVal(det["details"]), "Bounce email (DSN) delivered to the sender")
		case "local_ingest":
			if evType == "message-ingest.error" {
				smtpErr = true
				smtpNote = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "Local mailbox ingestion failed")
			} else {
				hasDelivered = true
				if evType == "message-ingest.spam" {
					smtpNote = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "Delivered to mailbox (Spam / Junk folder)")
				} else if evType == "message-ingest.duplicate" {
					smtpNote = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "Duplicate message skipped (already in mailbox)")
				} else {
					smtpNote = firstNonEmpty(strVal(det["details"]), strVal(det["reason"]), "Delivered to local mailbox")
				}
			}
		case "brevo_webhook", "relay_webhook":
			relEv := firstNonEmpty(strVal(det["event_type"]), strVal(det["event"]), ev.Status)
			relReason := strVal(det["reason"])
			relayNote = fmt.Sprintf("%s webhook: %s", entry.RouteUsed, relEv)
			if relReason != "" {
				relayNote += " — " + relReason
				primaryDetail = relReason
			}
			if ev.Status == "delivered" {
				hasDelivered = true
			} else if ev.Status == "bounced" || ev.Status == "spam_complaint" {
				smtpErr = true
			} else if ev.Status == "deferred" {
				smtpWarn = true
			}
		}
	}

	// Fallback check from recipient rows if telemetry was compacted
	for _, r := range recipients {
		if r.MxHost != "" && len(mxHosts) == 0 {
			mxHosts = []string{r.MxHost}
		}
		if r.SmtpCode > 0 && primaryCode == 0 {
			primaryCode = int(r.SmtpCode)
		}
		isFailureRow := r.Status == "bounced" || r.Status == "deferred" || r.Status == "blocked" || r.Status == "spam_complaint"
		if isFailureRow && r.Diagnostic != "" && r.Diagnostic != "Accepted" && primaryDetail == "" {
			primaryDetail = r.Diagnostic
		}
		if r.Status == "bounced" {
			smtpErr = true
		} else if r.Status == "deferred" {
			smtpWarn = true
		} else if r.Status == "relayed" {
			hasRelayed = true
		} else if r.Status == "delivered" {
			hasDelivered = true
		}
	}

	// 4. DNS / MX / Route Lookup
	if gateStatus == "error" || gateStatus == "warn" {
		nodes = append(nodes, FlowchartNode{Key: "dns_mx", Title: "DNS & MX Lookup", Subtitle: "Skipped", Status: "skipped"})
	} else if isInbound {
		nodes = append(nodes, FlowchartNode{Key: "dns_mx", Title: "Domain Routing", Subtitle: "Local domain matched: " + entry.DomainName, Status: "ok"})
	} else if isRelay {
		nodes = append(nodes, FlowchartNode{Key: "dns_mx", Title: "Relay Target", Subtitle: fmt.Sprintf("Routing through %s (skips direct MX)", entry.RouteUsed), Status: "ok"})
	} else {
		mxSub := "Waiting for DNS/MX lookup..."
		mxSt := "pending"
		if len(mxHosts) > 0 {
			mxSt = "ok"
			mxSub = strings.Join(mxHosts, " → ")
			if len(mxIPs) > 0 {
				mxSub += " [" + strings.Join(mxIPs, ", ") + "]"
			}
			if tlsNote != "" {
				mxSub += " · " + tlsNote
			}
		} else if entry.FinalStatus == "delivered" || entry.FinalStatus == "bounced" {
			mxSt = "ok"
			mxSub = "MX resolved"
		}
		nodes = append(nodes, FlowchartNode{Key: "dns_mx", Title: "DNS & MX Lookup", Subtitle: mxSub, Status: mxSt})
	}

	// 5. Network & TLS Hop
	if gateStatus == "error" || gateStatus == "warn" {
		nodes = append(nodes, FlowchartNode{Key: "network_tls", Title: "Network & TLS Connection", Subtitle: "Skipped", Status: "skipped"})
	} else if isInbound {
		nodes = append(nodes, FlowchartNode{Key: "network_tls", Title: "Local Mailbox Delivery", Subtitle: "Delivered locally via Stalwart", Status: "ok"})
	} else {
		nSt := "pending"
		nSub := "Waiting to connect to remote mail server..."
		if netWarn && (hasDelivered || hasRelayed || smtpErr) {
			nSt = "warn"
			nSub = "Connection retry/fallback occurred: " + netErr
		} else if netWarn {
			nSt = "error"
			nSub = netErr
		} else if netNote != "" {
			nSt = "ok"
			nSub = netNote
		} else if hasDelivered || hasRelayed || smtpErr {
			nSt = "ok"
			nSub = "SMTP TLS handshake completed"
		}
		if maxElapsedMs > 30000 && nSt == "ok" {
			nSt = "warn"
			nSub = fmt.Sprintf("Slow connection (%ds — TCP timeout on Port 25 before fallback)", maxElapsedMs/1000)
		}
		nodes = append(nodes, FlowchartNode{Key: "network_tls", Title: "Network & TLS Connection", Subtitle: nSub, Status: nSt, Detail: netErr})
	}

	// 6. Remote Server Response / Local Ingest
	verdictTitle := "Remote Server Response"
	if isInbound {
		verdictTitle = "Mailbox Storage"
	}
	if gateStatus == "error" || gateStatus == "warn" {
		nodes = append(nodes, FlowchartNode{Key: "verdict", Title: verdictTitle, Subtitle: "Not transmitted", Status: "skipped"})
	} else {
		vSt := "pending"
		vSub := "Waiting for remote SMTP server response..."
		if isInbound {
			vSub = "Delivering message to local mailbox..."
		}
		var vDetail string
		if smtpErr {
			vSt = "error"
			vSub = firstNonEmpty(smtpNote, entry.Reason, "Rejected by remote server")
			vDetail = primaryDetail
		} else if smtpWarn {
			vSt = "warn"
			vSub = firstNonEmpty(smtpNote, entry.Reason, "Deferred — retrying in Mail Queue")
			vDetail = primaryDetail
		} else if isRelay && relayNote != "" {
			vSt = "ok"
			vSub = relayNote
		} else if hasDelivered || (isInbound && entry.FinalStatus == "delivered") {
			vSt = "ok"
			if isInbound {
				vSub = firstNonEmpty(smtpNote, entry.Reason, "Stored in recipient mailbox")
			} else {
				vSub = firstNonEmpty(smtpNote, "250 OK — Accepted by destination mail server")
			}
		} else if hasRelayed || entry.FinalStatus == "relayed" {
			vSt = "ok"
			vSub = firstNonEmpty(smtpNote, fmt.Sprintf("250 OK — Accepted by relay (%s)", entry.RouteUsed))
		} else if isInbound && entry.FinalStatus == "accepted" {
			vSt = "ok"
			vSub = "Stored in recipient mailbox"
		}
		nodes = append(nodes, FlowchartNode{Key: "verdict", Title: verdictTitle, Subtitle: vSub, Status: vSt, Detail: vDetail})
	}

	// 7. Final Outcome / DSN Return
	finalSt := "pending"
	finalSub := "In progress (" + entry.FinalStatus + ")"
	switch entry.FinalStatus {
	case "delivered", "released":
		finalSt = "ok"
		finalSub = "Delivered to destination"
	case "relayed":
		finalSt = "warn"
		finalSub = fmt.Sprintf("Handed off to %s; waiting for provider webhook to confirm delivery (set Webhook Secret and URL in Outbound Relays)", entry.RouteUsed)
	case "partial":
		finalSt = "warn"
		finalSub = "Partially delivered: some recipients succeeded while others failed or were deferred"
	case "deferred":
		finalSt = "warn"
		finalSub = "Deferred — Stalwart will retry automatically from Mail Queue"
	case "bounced", "blocked", "spam_complaint", "discarded":
		finalSt = "error"
		finalSub = firstNonEmpty(dsnNote, entry.Reason, "Delivery failed permanently")
	case "quarantined":
		finalSt = "warn"
		finalSub = "Held in Quarantine awaiting admin approval"
	case "accepted":
		if isInbound {
			finalSt = "ok"
			finalSub = "Inbound message accepted"
		} else {
			finalSt = "pending"
			finalSub = "Delivery in progress — remote server has not returned a final response yet"
		}
	}
	nodes = append(nodes, FlowchartNode{
		Key:       "outcome",
		Title:     "Final Outcome",
		Subtitle:  finalSub,
		Status:    finalSt,
		Timestamp: entry.UpdatedAt.Format(time.RFC3339),
	})

	var diagOut *diag.Diagnosis
	if finalSt == "error" || smtpErr || smtpWarn || netWarn {
		rawErr := firstNonEmpty(primaryDetail, netErr, entry.Reason)
		d := diag.ExplainSMTP(primaryCode, "", rawErr)
		if d.Summary != "" {
			diagOut = &d
		}
	}

	return FlightFlowchart{Nodes: nodes, Diagnosis: diagOut}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return fmt.Sprint(x)
	}
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func intVal(v any) int {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
		return 0
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func durationMsVal(v any) int {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return int(n)
		}
		if f, err := x.Float64(); err == nil {
			return int(f)
		}
		return 0
	case float64:
		return int(x)
	case int:
		return x
	case string:
		s := strings.TrimSpace(x)
		if strings.HasSuffix(s, "ms") {
			n, _ := strconv.Atoi(strings.TrimSuffix(s, "ms"))
			return n
		}
		if strings.HasSuffix(s, "s") {
			n, _ := strconv.ParseFloat(strings.TrimSuffix(s, "s"), 64)
			return int(n * 1000)
		}
		n, _ := strconv.Atoi(s)
		return n
	default:
		return 0
	}
}

func strSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{strings.ToLower(strings.TrimSpace(x))}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			s := strings.ToLower(strings.TrimSpace(strVal(item)))
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(x))
		for _, s := range x {
			s = strings.ToLower(strings.TrimSpace(s))
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
