package hooks

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"mime"
	"mime/multipart"
	"net/mail"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/rahulmanek/manekpanel/internal/crypto"
	"github.com/rahulmanek/manekpanel/internal/mail/rules"
)

// HookRequest mirrors both Stalwart v1.x nested HTTP MTA Hook JSON and flat test JSON.
type HookRequest struct {
	Context  HookContext  `json:"context"`
	Envelope HookEnvelope `json:"envelope"`
	Message  *HookMessage `json:"message,omitempty"`
}

func (r *HookRequest) UnmarshalJSON(data []byte) error {
	var raw struct {
		Context struct {
			SessionID      string          `json:"session_id"`
			Stage          string          `json:"stage"`
			ClientIP       string          `json:"client_ip"`
			ClientHostname string          `json:"client_hostname"`
			Listener       string          `json:"listener"`
			SASLLogin      string          `json:"sasl_login"`
			TLS            json.RawMessage `json:"tls"`
			Client         *struct {
				IP   string `json:"ip"`
				PTR  string `json:"ptr"`
				HELO string `json:"helo"`
			} `json:"client"`
			SASL *struct {
				Login string `json:"login"`
			} `json:"sasl"`
			Server *struct {
				Name string `json:"name"`
				Port int    `json:"port"`
			} `json:"server"`
			Queue *struct {
				ID string `json:"id"`
			} `json:"queue"`
		} `json:"context"`
		Envelope struct {
			MailFrom string   `json:"mail_from"`
			RcptTo   []string `json:"rcpt_to"`
			From     *struct {
				Address string `json:"address"`
			} `json:"from"`
			To []struct {
				Address string `json:"address"`
			} `json:"to"`
		} `json:"envelope"`
		Message *struct {
			Headers  json.RawMessage `json:"headers"`
			Body     string          `json:"body"`
			Contents string          `json:"contents"`
		} `json:"message"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	r.Context = HookContext{
		SessionID:      raw.Context.SessionID,
		Stage:          raw.Context.Stage,
		ClientIP:       raw.Context.ClientIP,
		ClientHostname: raw.Context.ClientHostname,
		Listener:       raw.Context.Listener,
		SASLLogin:      raw.Context.SASLLogin,
	}
	if raw.Context.Client != nil {
		if r.Context.ClientIP == "" {
			r.Context.ClientIP = raw.Context.Client.IP
		}
		if r.Context.ClientHostname == "" {
			r.Context.ClientHostname = raw.Context.Client.HELO
		}
	}
	if raw.Context.SASL != nil && r.Context.SASLLogin == "" {
		r.Context.SASLLogin = raw.Context.SASL.Login
	}
	if raw.Context.Queue != nil && r.Context.SessionID == "" {
		r.Context.SessionID = raw.Context.Queue.ID
	}
	if raw.Context.Server != nil && r.Context.Listener == "" {
		if raw.Context.Server.Port == 465 || raw.Context.Server.Port == 587 {
			r.Context.Listener = "submission"
		} else {
			r.Context.Listener = "smtp"
		}
	}

	r.Envelope = HookEnvelope{
		MailFrom: raw.Envelope.MailFrom,
		RcptTo:   raw.Envelope.RcptTo,
	}
	if raw.Envelope.From != nil && r.Envelope.MailFrom == "" {
		r.Envelope.MailFrom = raw.Envelope.From.Address
	}
	if len(raw.Envelope.To) > 0 && len(r.Envelope.RcptTo) == 0 {
		for _, t := range raw.Envelope.To {
			if t.Address != "" {
				r.Envelope.RcptTo = append(r.Envelope.RcptTo, t.Address)
			}
		}
	}

	if raw.Message != nil {
		msg := &HookMessage{
			Headers: map[string][]string{},
			Body:    raw.Message.Body,
		}
		if msg.Body == "" && raw.Message.Contents != "" {
			// Stalwart sends full raw RFC 5322 contents; parse headers if headers map wasn't populated.
			msg.Body = raw.Message.Contents
			if parsed, pErr := mail.ReadMessage(strings.NewReader(raw.Message.Contents)); pErr == nil {
				for k, v := range parsed.Header {
					msg.Headers[k] = v
				}
			}
		}
		if len(raw.Message.Headers) > 0 {
			var mapHdr map[string][]string
			if json.Unmarshal(raw.Message.Headers, &mapHdr) == nil {
				for k, v := range mapHdr {
					msg.Headers[k] = v
				}
			} else {
				var pairHdr [][]string
				if json.Unmarshal(raw.Message.Headers, &pairHdr) == nil {
					for _, p := range pairHdr {
						if len(p) == 2 {
							msg.Headers[p[0]] = append(msg.Headers[p[0]], p[1])
						}
					}
				}
			}
		}
		r.Message = msg
	}
	return nil
}

type HookContext struct {
	SessionID      string `json:"session_id"`
	Stage          string `json:"stage"` // connect, ehlo, mail, rcpt, data
	ClientIP       string `json:"client_ip"`
	ClientHostname string `json:"client_hostname"`
	Listener       string `json:"listener"`
	SASLLogin      string `json:"sasl_login,omitempty"`
	TLS            bool   `json:"tls"`
}

type HookEnvelope struct {
	MailFrom string   `json:"mail_from"`
	RcptTo   []string `json:"rcpt_to"`
}

type HookMessage struct {
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

type HookModification struct {
	Type  string `json:"type"` // add_header, add_recipient, del_recipient
	Name  string `json:"name,omitempty"`
	Value string `json:"value"`
}

type HookRejectResponse struct {
	Status         int    `json:"status"`
	EnhancedStatus string `json:"enhanced_status"`
	Message        string `json:"message"`
	Disconnect     bool   `json:"disconnect"`
}

type HookResponse struct {
	Action        string              `json:"action"` // Accept, Reject, Discard
	Modifications []HookModification  `json:"modifications,omitempty"`
	Response      *HookRejectResponse `json:"response,omitempty"`
}

// Store defines the database, blob storage, and route lookup methods used by the MTA hook processor.
type Store interface {
	LookupMailboxRules(ctx context.Context, email string, dir rules.Direction) (mailboxID uuid.UUID, routeUsed string, relayProfileID *uuid.UUID, list []rules.Rule, found bool, err error)
	RecordHookOutcome(ctx context.Context, rec LedgerOutcome) (ledgerID uuid.UUID, err error)
	SaveQuarantine(ctx context.Context, item QuarantineInput) error
}

type AutoresponderConfig struct {
	Enabled bool   `json:"enabled"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

type MailboxRuntime struct {
	IsActive        bool
	MaxSendsPerHour int
	ForwardTargets  []string
	Autoresponder   AutoresponderConfig
}

// RuntimeStore extends Store with live account suspension, rate limits, forwarders, and autoresponders.
type RuntimeStore interface {
	LookupMailboxRuntime(ctx context.Context, email string, rcpts []string, dir rules.Direction) (MailboxRuntime, error)
	IncrementHourlySend(ctx context.Context, mailboxID uuid.UUID, maxPerHour int) (allowed bool, current int, err error)
	ReserveAutoReply(ctx context.Context, mailboxID uuid.UUID, senderEmail string) (bool, error)
}

type LedgerOutcome struct {
	MessageID      string
	SessionID      string
	MailboxID      *uuid.UUID
	Direction      rules.Direction
	FromAddr       string
	ToAddrs        []string
	Subject        string
	RouteUsed      string
	RelayProfileID *uuid.UUID
	SpamScore      float64
	FinalStatus    string
	RuleID         *uuid.UUID
	Stage          string
	Reason         string
	Detail         map[string]any
}

type QuarantineInput struct {
	LedgerID   uuid.UUID
	MailboxID  *uuid.UUID
	Direction  rules.Direction
	RuleID     *uuid.UUID
	FromAddr   string
	ToAddrs    []string
	Subject    string
	RawEML     []byte
	RawEMLName string
}

type Processor struct {
	store      Store
	box        *crypto.Box
	hookSecret string
	autoReply  func(from, to, subject, body string) error
}

func NewProcessor(store Store, box *crypto.Box, hookSecret string) *Processor {
	return &Processor{store: store, box: box, hookSecret: hookSecret}
}

func (p *Processor) SetAutoReplySender(fn func(from, to, subject, body string) error) {
	p.autoReply = fn
}

func (p *Processor) VerifyBearer(authHeader string) bool {
	if p.hookSecret == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	return subtle.ConstantTimeCompare([]byte(p.hookSecret), []byte(tok)) == 1
}

func stripHeaderCRLF(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
}

func hookTempFailResponse() HookResponse {
	return HookResponse{
		Action: "reject",
		Response: &HookRejectResponse{
			Status:         451,
			EnhancedStatus: "4.3.0",
			Message:        "Temporary error checking mail policy; please try again",
		},
	}
}

// Process evaluates Stalwart MTA hook stages and logs every outcome to the mail ledger.
func (p *Processor) Process(ctx context.Context, req HookRequest) (HookResponse, error) {
	dir := detectDirection(req.Context)
	targetEmail := primaryMailboxForDirection(dir, req.Context, req.Envelope)

	// Check quarantine release bypass header at data stage.
	if req.Context.Stage == "data" && req.Message != nil && p.box != nil {
		if sig := firstHeader(req.Message.Headers, "X-Panel-Release"); sig != "" {
			payload := releasePayload(req.Envelope.MailFrom, req.Envelope.RcptTo)
			if p.box.VerifyToken(payload, sig) {
				_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
					MessageID:   cleanMsgID(firstHeader(req.Message.Headers, "Message-ID")),
					SessionID:   req.Context.SessionID,
					Direction:   dir,
					FromAddr:    req.Envelope.MailFrom,
					ToAddrs:     req.Envelope.RcptTo,
					Subject:     firstHeader(req.Message.Headers, "Subject"),
					RouteUsed:   "quarantine_release",
					FinalStatus: "accepted",
					Stage:       req.Context.Stage,
					Reason:      "Approved quarantine release",
				})
				return HookResponse{Action: "accept"}, nil
			}
		}
	}

	mbID, routeUsed, relayID, ruleList, found, err := p.store.LookupMailboxRules(ctx, targetEmail, dir)
	if err != nil {
		return hookTempFailResponse(), err
	}

	var mbPtr *uuid.UUID
	if found {
		mbPtr = &mbID
	}
	if routeUsed == "" {
		routeUsed = "direct"
	}

	msgCtx := rules.MessageContext{
		Direction:  dir,
		Sender:     req.Envelope.MailFrom,
		Recipients: req.Envelope.RcptTo,
		ClientIP:   req.Context.ClientIP,
	}
	var subject, msgID string
	var rawEML []byte
	if req.Message != nil {
		msgCtx.Headers = req.Message.Headers
		subject = firstHeader(req.Message.Headers, "Subject")
		msgID = cleanMsgID(firstHeader(req.Message.Headers, "Message-ID"))
		msgCtx.Subject = subject
		msgCtx.Body = req.Message.Body
		msgCtx.SizeBytes = int64(len(req.Message.Body))
		msgCtx.SpamScore = parseSpamScore(req.Message.Headers)
		rawEML = buildRawEML(req.Message)
		msgCtx.AttachmentExts = extractAttachmentExts(rawEML)
	}

	var rtMeta MailboxRuntime
	var hasRT bool
	if rtStore, ok := p.store.(RuntimeStore); ok {
		if m, rErr := rtStore.LookupMailboxRuntime(ctx, targetEmail, req.Envelope.RcptTo, dir); rErr == nil {
			rtMeta = m
			hasRT = true
			if found && !rtMeta.IsActive {
				if req.Context.Stage == "data" {
					_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
						MessageID:      msgID,
						SessionID:      req.Context.SessionID,
						MailboxID:      mbPtr,
						Direction:      dir,
						FromAddr:       req.Envelope.MailFrom,
						ToAddrs:        req.Envelope.RcptTo,
						Subject:        subject,
						RouteUsed:      routeUsed,
						RelayProfileID: relayID,
						FinalStatus:    "blocked",
						Stage:          "data",
						Reason:         "Mailbox is suspended",
					})
				}
				return HookResponse{
					Action: "reject",
					Response: &HookRejectResponse{
						Status:         550,
						EnhancedStatus: "5.7.1",
						Message:        "Mailbox is suspended",
					},
				}, nil
			}
			if dir == rules.DirectionOutbound && req.Context.Stage == "data" && found && rtMeta.MaxSendsPerHour > 0 {
				allowed, count, limErr := rtStore.IncrementHourlySend(ctx, mbID, rtMeta.MaxSendsPerHour)
				if limErr == nil && !allowed {
					_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
						MessageID:      msgID,
						SessionID:      req.Context.SessionID,
						MailboxID:      mbPtr,
						Direction:      dir,
						FromAddr:       req.Envelope.MailFrom,
						ToAddrs:        req.Envelope.RcptTo,
						Subject:        subject,
						RouteUsed:      routeUsed,
						RelayProfileID: relayID,
						FinalStatus:    "rate_limited",
						Stage:          "data",
						Reason:         fmt.Sprintf("Hourly outbound limit exceeded (%d/%d)", count, rtMeta.MaxSendsPerHour),
					})
					return HookResponse{
						Action: "reject",
						Response: &HookRejectResponse{
							Status:         550,
							EnhancedStatus: "5.7.1",
							Message:        "Hourly outbound rate limit exceeded",
						},
					}, nil
				}
			}
		}
	}

	eval := rules.Evaluate(ruleList, msgCtx)

	var matchedRulePtr *uuid.UUID
	if eval.MatchedRuleID != "" {
		if parsed, parseErr := uuid.Parse(eval.MatchedRuleID); parseErr == nil {
			matchedRulePtr = &parsed
		}
	}

	// Non-data stages only log & block if a sender/recipient rule triggers early.
	if req.Context.Stage != "data" {
		if eval.Decision == rules.DecisionBlock {
			_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
				MessageID:      msgID,
				SessionID:      req.Context.SessionID,
				MailboxID:      mbPtr,
				Direction:      dir,
				FromAddr:       req.Envelope.MailFrom,
				ToAddrs:        req.Envelope.RcptTo,
				Subject:        subject,
				RouteUsed:      routeUsed,
				RelayProfileID: relayID,
				FinalStatus:    "blocked",
				RuleID:         matchedRulePtr,
				Stage:          req.Context.Stage,
				Reason:         eval.Reason,
				Detail:         map[string]any{"rule_name": eval.MatchedRuleName, "client_ip": req.Context.ClientIP},
			})
			return HookResponse{
				Action: "reject",
				Response: &HookRejectResponse{
					Status:         550,
					EnhancedStatus: "5.7.1",
					Message:        eval.Reason,
					Disconnect:     false,
				},
			}, nil
		}
		return HookResponse{Action: "accept"}, nil
	}

	// Data stage: evaluate rules and record the outcome in mail_ledger.
	switch eval.Decision {
	case rules.DecisionBlock:
		_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
			MessageID:      msgID,
			SessionID:      req.Context.SessionID,
			MailboxID:      mbPtr,
			Direction:      dir,
			FromAddr:       req.Envelope.MailFrom,
			ToAddrs:        req.Envelope.RcptTo,
			Subject:        subject,
			RouteUsed:      routeUsed,
			RelayProfileID: relayID,
			SpamScore:      msgCtx.SpamScore,
			FinalStatus:    "blocked",
			RuleID:         matchedRulePtr,
			Stage:          "data",
			Reason:         eval.Reason,
			Detail:         map[string]any{"rule_name": eval.MatchedRuleName, "headers": msgCtx.Headers},
		})
		return HookResponse{
			Action: "reject",
			Response: &HookRejectResponse{
				Status:         550,
				EnhancedStatus: "5.7.1",
				Message:        eval.Reason,
				Disconnect:     false,
			},
		}, nil

	case rules.DecisionDiscard:
		_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
			MessageID:      msgID,
			SessionID:      req.Context.SessionID,
			MailboxID:      mbPtr,
			Direction:      dir,
			FromAddr:       req.Envelope.MailFrom,
			ToAddrs:        req.Envelope.RcptTo,
			Subject:        subject,
			RouteUsed:      routeUsed,
			RelayProfileID: relayID,
			SpamScore:      msgCtx.SpamScore,
			FinalStatus:    "discarded",
			RuleID:         matchedRulePtr,
			Stage:          "data",
			Reason:         eval.Reason,
			Detail:         map[string]any{"rule_name": eval.MatchedRuleName, "policy_name": eval.MatchedPolicyName},
		})
		return HookResponse{Action: "discard"}, nil

	case rules.DecisionQuarantine:
		ledgerID, err := p.store.RecordHookOutcome(ctx, LedgerOutcome{
			MessageID:      msgID,
			SessionID:      req.Context.SessionID,
			MailboxID:      mbPtr,
			Direction:      dir,
			FromAddr:       req.Envelope.MailFrom,
			ToAddrs:        req.Envelope.RcptTo,
			Subject:        subject,
			RouteUsed:      routeUsed,
			RelayProfileID: relayID,
			SpamScore:      msgCtx.SpamScore,
			FinalStatus:    "quarantined",
			RuleID:         matchedRulePtr,
			Stage:          "data",
			Reason:         eval.Reason,
			Detail:         map[string]any{"rule_name": eval.MatchedRuleName},
		})
		if err != nil {
			return hookTempFailResponse(), err
		}
		blobName := fmt.Sprintf("%s.eml", uuid.NewString())
		if err := p.store.SaveQuarantine(ctx, QuarantineInput{
			LedgerID:   ledgerID,
			MailboxID:  mbPtr,
			Direction:  dir,
			RuleID:     matchedRulePtr,
			FromAddr:   req.Envelope.MailFrom,
			ToAddrs:    req.Envelope.RcptTo,
			Subject:    subject,
			RawEML:     rawEML,
			RawEMLName: blobName,
		}); err != nil {
			return hookTempFailResponse(), err
		}
		return HookResponse{Action: "discard"}, nil

	default:
		_, _ = p.store.RecordHookOutcome(ctx, LedgerOutcome{
			MessageID:      msgID,
			SessionID:      req.Context.SessionID,
			MailboxID:      mbPtr,
			Direction:      dir,
			FromAddr:       req.Envelope.MailFrom,
			ToAddrs:        req.Envelope.RcptTo,
			Subject:        subject,
			RouteUsed:      routeUsed,
			RelayProfileID: relayID,
			SpamScore:      msgCtx.SpamScore,
			FinalStatus:    "accepted",
			RuleID:         matchedRulePtr,
			Stage:          "data",
			Reason:         firstNonEmpty(eval.Reason, "Accepted"),
			Detail:         map[string]any{"rule_name": eval.MatchedRuleName, "webhooks": eval.WebhookURLs},
		})
		mods := make([]HookModification, 0, len(eval.AddHeaders)+len(eval.AddRecipients)+1)
		for _, h := range eval.AddHeaders {
			hn := stripHeaderCRLF(h.Name)
			hv := stripHeaderCRLF(h.Value)
			if hn != "" {
				mods = append(mods, HookModification{Type: "addHeader", Value: fmt.Sprintf("%s: %s", hn, hv)})
			}
		}
		if eval.SubjectPrefix != "" && subject != "" {
			if cleanPrefix := stripHeaderCRLF(eval.SubjectPrefix); cleanPrefix != "" {
				mods = append(mods, HookModification{Type: "addHeader", Value: "X-Panel-Subject-Tag: " + cleanPrefix})
			}
		}
		seenRcpt := make(map[string]bool, len(req.Envelope.RcptTo))
		for _, orig := range req.Envelope.RcptTo {
			seenRcpt[strings.ToLower(strings.TrimSpace(orig))] = true
		}
		appendRcpt := func(addr string) {
			norm := strings.ToLower(strings.TrimSpace(addr))
			if norm == "" || seenRcpt[norm] {
				return
			}
			seenRcpt[norm] = true
			mods = append(mods, HookModification{Type: "addRecipient", Value: strings.TrimSpace(addr)})
		}
		for _, r := range eval.AddRecipients {
			appendRcpt(r)
		}
		if dir == rules.DirectionInbound && hasRT {
			for _, fwd := range rtMeta.ForwardTargets {
				appendRcpt(fwd)
			}
			if found && rtMeta.Autoresponder.Enabled && p.autoReply != nil && shouldSendAutoReplyMsg(req.Envelope.MailFrom, msgCtx.Headers) {
				if rtStore, ok := p.store.(RuntimeStore); ok {
					if okToSend, _ := rtStore.ReserveAutoReply(ctx, mbID, req.Envelope.MailFrom); okToSend {
						arSubj := stripHeaderCRLF(firstNonEmpty(rtMeta.Autoresponder.Subject, subject))
						arBody := rtMeta.Autoresponder.Body
						fromAddr, toAddr := stripHeaderCRLF(targetEmail), stripHeaderCRLF(req.Envelope.MailFrom)
						go func() { _ = p.autoReply(fromAddr, toAddr, arSubj, arBody) }()
					}
				}
			}
		}
		return HookResponse{Action: "accept", Modifications: mods}, nil
	}
}

func ReleaseToken(box *crypto.Box, from string, to []string) string {
	return box.SignToken(releasePayload(from, to))
}

func releasePayload(from string, to []string) string {
	return strings.ToLower(strings.TrimSpace(from)) + "->" + strings.ToLower(strings.Join(to, ","))
}

func detectDirection(ctx HookContext) rules.Direction {
	l := strings.ToLower(ctx.Listener)
	if ctx.SASLLogin != "" || strings.Contains(l, "submission") {
		return rules.DirectionOutbound
	}
	return rules.DirectionInbound
}

func primaryMailboxForDirection(dir rules.Direction, ctx HookContext, env HookEnvelope) string {
	if dir == rules.DirectionOutbound {
		if ctx.SASLLogin != "" {
			return ctx.SASLLogin
		}
		return env.MailFrom
	}
	if len(env.RcptTo) > 0 {
		return env.RcptTo[0]
	}
	return ""
}

func firstHeader(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}
	}
	return ""
}

func cleanMsgID(id string) string {
	return strings.Trim(strings.TrimSpace(id), "<>")
}

func buildRawEML(msg *HookMessage) []byte {
	var buf bytes.Buffer
	for k, vals := range msg.Headers {
		for _, v := range vals {
			buf.WriteString(k)
			buf.WriteString(": ")
			buf.WriteString(v)
			buf.WriteString("\r\n")
		}
	}
	buf.WriteString("\r\n")
	buf.WriteString(msg.Body)
	return buf.Bytes()
}

func extractAttachmentExts(raw []byte) []string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	ct := msg.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return nil
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	var exts []string
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if fn := part.FileName(); fn != "" {
			if dot := strings.LastIndex(fn, "."); dot >= 0 && dot+1 < len(fn) {
				exts = append(exts, strings.ToLower(fn[dot+1:]))
			}
		}
	}
	return exts
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func shouldSendAutoReplyMsg(sender string, headers map[string][]string) bool {
	s := strings.ToLower(strings.TrimSpace(sender))
	if s == "" || s == "<>" || strings.Contains(s, "noreply") || strings.Contains(s, "no-reply") || strings.Contains(s, "mailer-daemon") || strings.Contains(s, "postmaster@") {
		return false
	}
	autoSub := strings.ToLower(firstHeader(headers, "Auto-Submitted"))
	if autoSub != "" && autoSub != "no" {
		return false
	}
	prec := strings.ToLower(firstHeader(headers, "Precedence"))
	if prec == "bulk" || prec == "list" || prec == "junk" {
		return false
	}
	return true
}

// MarshalJSONRaw marshals v to json.RawMessage.
func MarshalJSONRaw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func parseSpamScore(headers map[string][]string) float64 {
	if raw := strings.TrimSpace(firstHeader(headers, "X-Spam-Score")); raw != "" {
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			return f
		}
	}
	for _, hdrName := range []string{"X-Spam-Result", "X-Spam-Status"} {
		val := firstHeader(headers, hdrName)
		if idx := strings.Index(strings.ToLower(val), "score="); idx >= 0 {
			rest := val[idx+6:]
			end := strings.IndexAny(rest, " /;\t\r\n")
			if end > 0 {
				rest = rest[:end]
			}
			if f, err := strconv.ParseFloat(strings.TrimSpace(rest), 64); err == nil {
				return f
			}
		}
	}
	return 0
}
