package stalwart

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTelemetryWebhookAndMXLookupSync(t *testing.T) {
	var seenMethods []string
	var seenMXStrategy string
	var seenWebhookLevel string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode jmap: %v", err)
			}
			mName := req.MethodCalls[0][0].(string)
			seenMethods = append(seenMethods, mName)
			switch mName {
			case "x:WebHook/get":
				_, _ = w.Write([]byte(`{"methodResponses":[["x:WebHook/get",{"accountId":"d333333","list":[]},"0"]]}`))
			case "x:WebHook/set":
				args := req.MethodCalls[0][1].(map[string]any)
				create := args["create"].(map[string]any)["panel_telemetry"].(map[string]any)
				seenWebhookLevel = create["level"].(string)
				if create["eventsPolicy"] != "include" {
					t.Fatalf("expected eventsPolicy=include, got %v", create["eventsPolicy"])
				}
				sigKey, ok := create["signatureKey"].(map[string]any)
				if !ok || sigKey["@type"] != "Value" || sigKey["secret"] == "" {
					t.Fatalf("expected signatureKey @type=Value with non-empty secret, got %+v", create["signatureKey"])
				}
				evs := create["events"].(map[string]any)
				if _, ok := evs["delivery.delivered"]; !ok {
					t.Fatalf("expected delivery.delivered key in events map")
				}
				if _, bad := evs["delivery.rate-limit"]; bad {
					t.Fatalf("obsolete invalid event delivery.rate-limit must not be in allowlist")
				}
				if _, bad := evs["queue.message-expired"]; bad {
					t.Fatalf("invalid event queue.message-expired must not be in allowlist")
				}
				if _, ok := evs["delivery.rate-limit-exceeded"]; !ok {
					t.Fatalf("expected delivery.rate-limit-exceeded in events map")
				}
				_, _ = w.Write([]byte(`{"methodResponses":[["x:WebHook/set",{"accountId":"d333333","created":{"panel_telemetry":{"id":"wh1"}}},"0"]]}`))
			case "x:MtaRoute/get":
				_, _ = w.Write([]byte(`{"methodResponses":[["x:MtaRoute/get",{"accountId":"d333333","list":[{"id":"mx1","name":"mx","@type":"Mx","ipLookupStrategy":"v4ThenV6"}]},"0"]]}`))
			case "x:MtaRoute/set":
				args := req.MethodCalls[0][1].(map[string]any)
				upd := args["update"].(map[string]any)["mx1"].(map[string]any)
				seenMXStrategy = upd["ipLookupStrategy"].(string)
				_, _ = w.Write([]byte(`{"methodResponses":[["x:MtaRoute/set",{"accountId":"d333333","updated":{"mx1":null}},"0"]]}`))
			case "x:Action/set":
				_, _ = w.Write([]byte(`{"methodResponses":[["x:Action/set",{"accountId":"d333333","created":{"reload":{"id":"r1"}}},"0"]]}`))
			}
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "admin:pass", "", "")
	if err := c.EnsureTelemetryWebhook(t.Context(), "http://127.0.0.1:8080/internal/hooks/stalwart-telemetry", "hooksec"); err != nil {
		t.Fatalf("EnsureTelemetryWebhook: %v", err)
	}
	if seenWebhookLevel != "debug" {
		t.Fatalf("expected webhook level=debug, got %q", seenWebhookLevel)
	}

	if err := c.SyncMXLookupStrategy(t.Context(), true); err != nil {
		t.Fatalf("SyncMXLookupStrategy: %v", err)
	}
	if seenMXStrategy != "v4Only" {
		t.Fatalf("expected ipLookupStrategy=v4Only, got %q", seenMXStrategy)
	}
	if len(seenMethods) < 4 {
		t.Fatalf("unexpected method calls: %v", seenMethods)
	}
}

func TestSyncRelayRouteSeparatesDestroyBeforeCreate(t *testing.T) {
	var routeSetPayloads []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode: %v", err)
			}
			mName := req.MethodCalls[0][0].(string)
			args := req.MethodCalls[0][1].(map[string]any)
			switch mName {
			case "x:MtaRoute/get":
				_, _ = w.Write([]byte(`{"methodResponses":[["x:MtaRoute/get",{"accountId":"d333333","list":[{"id":"r_old","name":"brevo_hello_idp","@type":"Relay"}]},"0"]]}`))
			case "x:MtaRoute/set":
				routeSetPayloads = append(routeSetPayloads, args)
				if args["destroy"] != nil && args["create"] != nil {
					t.Fatalf("destroy and create must never run in the same MtaRoute/set call: %+v", args)
				}
				_, _ = w.Write([]byte(`{"methodResponses":[["x:MtaRoute/set",{"accountId":"d333333"},"0"]]}`))
			case "x:Action/set":
				_, _ = w.Write([]byte(`{"methodResponses":[["x:Action/set",{"accountId":"d333333","created":{"reload":{"id":"r1"}}},"0"]]}`))
			}
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "admin:pass", "", "")
	if err := c.SyncRelayRoute(t.Context(), RelayRouteConfig{
		Name: "brevo_hello_idp", Host: "smtp-relay.brevo.com", Port: 587, Username: "u", Password: "p",
	}); err != nil {
		t.Fatalf("SyncRelayRoute: %v", err)
	}
	if len(routeSetPayloads) != 2 || routeSetPayloads[0]["destroy"] == nil || routeSetPayloads[1]["create"] == nil {
		t.Fatalf("expected [destroy, create], got %+v", routeSetPayloads)
	}
}

func TestSyncAccountProfileIdempotentAndBatched(t *testing.T) {
	var contactBatchSizes []int
	var identityUpdated bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var resps [][]any
			for _, mc := range req.MethodCalls {
				method := mc[0].(string)
				args := mc[1].(map[string]any)
				cid := mc[2].(string)
				switch method {
				case "x:Domain/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{{"id": "d1", "name": "acme.test"}}}, cid})
				case "x:Account/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{{"id": "acct_hello", "name": "hello", "domainId": "d1", "emailAddress": "hello@acme.test"}}}, cid})
				case "Identity/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{{"id": "id_existing", "email": "hello@acme.test"}}}, cid})
				case "Identity/set":
					if upd, ok := args["update"].(map[string]any); ok && upd["id_existing"] != nil {
						identityUpdated = true
					}
					resps = append(resps, []any{method, map[string]any{"updated": map[string]any{"id_existing": nil}}, cid})
				case "AddressBook/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{{"id": "book_1", "isDefault": true}}}, cid})
				case "ContactCard/get":
					resps = append(resps, []any{method, map[string]any{"list": []map[string]any{{"id": "card_dup", "uid": "uid-0", "emails": map[string]any{"e0": map[string]any{"address": "dup@example.com"}}}}}, cid})
				case "ContactCard/set":
					batch := 0
					if cr, ok := args["create"].(map[string]any); ok {
						batch += len(cr)
					}
					if up, ok := args["update"].(map[string]any); ok {
						batch += len(up)
					}
					contactBatchSizes = append(contactBatchSizes, batch)
					resps = append(resps, []any{method, map[string]any{"created": map[string]any{}}, cid})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer srv.Close()

	var contacts []ContactSyncInput
	for i := 0; i < 105; i++ {
		email := "c@example.com"
		if i == 0 {
			email = "dup@example.com"
		}
		contacts = append(contacts, ContactSyncInput{
			UID:       "uid-" + string(rune('0'+i%10)) + "-" + string(rune('a'+i/10)),
			FullName:  "Contact",
			Emails:    []ContactTypedVal{{Type: "work", Value: email}},
			FirstName: "Contact",
		})
	}
	contacts[0].UID = "uid-0"

	c := NewClient(srv.URL, "admin:pass", "", "")
	iw, cw, err := c.SyncAccountProfile(t.Context(), "hello@acme.test", []IdentitySyncInput{{
		Name: "Alice", Email: "hello@acme.test", Signature: "<b>Hi</b>", HTMLSignature: true,
	}}, contacts)
	if err != nil {
		t.Fatalf("SyncAccountProfile: %v", err)
	}
	if !identityUpdated || iw != 1 || cw != 105 {
		t.Fatalf("unexpected sync counts: identityUpdated=%v iw=%d cw=%d", identityUpdated, iw, cw)
	}
	if len(contactBatchSizes) != 2 || contactBatchSizes[0]+contactBatchSizes[1] != 105 {
		t.Fatalf("expected 2 ContactCard/set batches totaling 105, got %v", contactBatchSizes)
	}
}

func TestEnsureServerMailIdentity(t *testing.T) {
	var createdDomain, defaultHostname, reportDomain, dsnFrom string
	var createdDKIM bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var resps [][]any
			for _, mc := range req.MethodCalls {
				mName := mc[0].(string)
				args := mc[1].(map[string]any)
				id := mc[2].(string)
				switch mName {
				case "x:Domain/get":
					var list []map[string]any
					if createdDomain != "" {
						list = append(list, map[string]any{"id": "dom-host", "name": createdDomain})
					}
					resps = append(resps, []any{"x:Domain/get", map[string]any{"accountId": "d333333", "list": list}, id})
				case "x:Domain/set":
					createdDomain = args["create"].(map[string]any)["dom"].(map[string]any)["name"].(string)
					resps = append(resps, []any{"x:Domain/set", map[string]any{"accountId": "d333333", "created": map[string]any{"dom": map[string]any{"id": "dom-host"}}}, id})
				case "x:DkimSignature/get":
					resps = append(resps, []any{"x:DkimSignature/get", map[string]any{"accountId": "d333333", "list": []any{}}, id})
				case "x:DkimSignature/set":
					createdDKIM = true
					resps = append(resps, []any{"x:DkimSignature/set", map[string]any{"accountId": "d333333", "created": map[string]any{"dkim": map[string]any{"id": "dk1"}}}, id})
				case "x:SystemSettings/set":
					upd := args["update"].(map[string]any)["singleton"].(map[string]any)
					defaultHostname = upd["defaultHostname"].(string)
					resps = append(resps, []any{"x:SystemSettings/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, id})
				case "x:ReportSettings/set":
					upd := args["update"].(map[string]any)["singleton"].(map[string]any)
					reportDomain = upd["outboundReportDomain"].(string)
					resps = append(resps, []any{"x:ReportSettings/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, id})
				case "x:DsnReportSettings/set":
					upd := args["update"].(map[string]any)["singleton"].(map[string]any)
					dsnFrom = upd["fromAddress"].(map[string]any)["else"].(string)
					resps = append(resps, []any{"x:DsnReportSettings/set", map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, id})
				case "x:Action/set":
					resps = append(resps, []any{"x:Action/set", map[string]any{"accountId": "d333333", "created": map[string]any{"r": map[string]any{"id": "r1"}}}, id})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "admin:pass", "", "")
	res, err := c.EnsureServerMailIdentity(t.Context(), "mail.example.net", func() (string, string, error) {
		return "PEM", "v=DKIM1; k=rsa; p=ABC", nil
	})
	if err != nil {
		t.Fatalf("EnsureServerMailIdentity: %v", err)
	}
	if !createdDKIM || defaultHostname != "mail.example.net" || reportDomain != "mail.example.net" || res.DKIMPublicTXT == "" {
		t.Fatalf("unexpected result: createdDKIM=%v host=%q report=%q res=%+v", createdDKIM, defaultHostname, reportDomain, res)
	}
	if dsnFrom != "'mailer-daemon@' + system('report_domain')" {
		t.Fatalf("unexpected dsnFrom expression: %q", dsnFrom)
	}

	var sawCustomSel bool
	customSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333"}}`))
		case "/jmap/":
			var req JMAPRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			var resps [][]any
			for _, mc := range req.MethodCalls {
				mName := mc[0].(string)
				args := mc[1].(map[string]any)
				id := mc[2].(string)
				switch mName {
				case "x:Domain/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{"id": "d_cust", "name": "mail.example.org"}}}, id})
				case "x:DkimSignature/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []any{}}, id})
				case "x:DkimSignature/set":
					if cr, ok := args["create"].(map[string]any)["dkim"].(map[string]any); ok && cr["selector"] == "customsel" {
						sawCustomSel = true
					}
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "created": map[string]any{"dkim": map[string]any{"id": "dk_cust"}}}, id})
				default:
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}, "created": map[string]any{"r": map[string]any{"id": "r1"}}}, id})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer customSrv.Close()
	c2 := NewClient(customSrv.URL, "admin:pass", "", "")
	res2, err := c2.EnsureServerMailIdentityWithSelector(t.Context(), "mail.example.org", "customsel", func() (string, string, error) {
		return "PEM", "v=DKIM1; k=rsa; p=XYZ", nil
	})
	if err != nil {
		t.Fatalf("EnsureServerMailIdentityWithSelector: %v", err)
	}
	if !sawCustomSel || res2.DKIMSelector != "customsel" {
		t.Fatalf("expected customsel selector synced to Stalwart, sawCustomSel=%v res2=%+v", sawCustomSel, res2)
	}
}

func TestMailServerSettingsGetAndUpdate(t *testing.T) {
	var maxMsgSize, dsnFrom, catchAll, remoteExpire string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			_, _ = w.Write([]byte(`{"primaryAccounts":{"urn:stalwart:jmap":"d333333","urn:ietf:params:jmap:mail":"m1"}}`))
		case "/jmap/":
			var req JMAPRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var resps [][]any
			for _, mc := range req.MethodCalls {
				mName := mc[0].(string)
				args := mc[1].(map[string]any)
				id := mc[2].(string)
				switch mName {
				case "x:SystemSettings/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{
						"defaultHostname": "mail.example.net",
						"defaultDomainId": "r",
						"maxConnections":  4096,
					}}}, id})
				case "x:ReportSettings/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{
						"outboundReportDomain": "mail.example.net",
					}}}, id})
				case "x:DsnReportSettings/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{
						"fromAddress": map[string]any{"match": map[string]any{}, "else": "'bounces@' + system('report_domain')"},
						"fromName":    map[string]any{"match": map[string]any{}, "else": "'Mail Delivery Subsystem'"},
					}}}, id})
				case "x:DmarcReportSettings/get", "x:TlsReportSettings/get", "x:MtaStageConnect/get", "x:MtaStageEhlo/get", "x:MtaStageAuth/get", "x:MtaStageRcpt/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []any{}}, id})
				case "x:MtaStageData/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{
						"maxMessages":    map[string]any{"match": map[string]any{}, "else": "20"},
						"maxMessageSize": map[string]any{"match": map[string]any{}, "else": "52428800"},
					}}}, id})
				case "x:MtaDeliverySchedule/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"id": "b", "name": "remote", "expiry": map[string]any{"expire": 172800000}},
						{"id": "c", "name": "dsn", "expiry": map[string]any{"maxAttempts": 8}},
					}}, id})
				case "x:MtaTlsStrategy/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"id": "tls-def", "name": "default", "startTls": "optional", "mtaSts": "optional", "dane": "optional"},
					}}, id})
				case "x:MtaQueueQuota/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"id": "q1", "messages": 50000, "size": 5368709120},
					}}, id})
				case "x:NetworkListener/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"name": "smtp", "protocol": "smtp", "bind": map[string]bool{"[::]:25": true}, "tls": map[string]bool{"implicit": false}},
					}}, id})
				case "x:DkimSignature/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"domainId": "r", "selector": "dkim", "publicKey": "PUBKEY123"},
					}}, id})
				case "x:Domain/get":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{
						{"id": "r", "catchAllAddress": "hello@acme.test"},
					}}, id})
				case "x:DsnReportSettings/set":
					upd := args["update"].(map[string]any)["singleton"].(map[string]any)
					dsnFrom = upd["fromAddress"].(map[string]any)["else"].(string)
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, id})
				case "x:MtaStageData/set":
					upd := args["update"].(map[string]any)["singleton"].(map[string]any)
					maxMsgSize = upd["maxMessageSize"].(map[string]any)["else"].(string)
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"singleton": nil}}, id})
				case "x:Domain/set":
					upd := args["update"].(map[string]any)["r"].(map[string]any)
					catchAll, _ = upd["catchAllAddress"].(string)
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"r": nil}}, id})
				case "x:MtaDeliverySchedule/set":
					upd := args["update"].(map[string]any)["b"].(map[string]any)
					remoteExpire = fmt.Sprintf("%.0f", upd["expiry"].(map[string]any)["expire"].(float64))
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"b": nil}}, id})
				case "x:Action/set":
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "created": map[string]any{"r": map[string]any{"id": "r1"}}}, id})
				default:
					resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{}}, id})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "admin:pass", "", "")
	got, err := c.GetMailServerSettings(t.Context())
	if err != nil {
		t.Fatalf("GetMailServerSettings: %v", err)
	}
	if got.DsnFromLocal != "bounces" || got.MaxMessageSizeMB != 50 || got.RemoteQueueExpiryHours != 48 || got.RoleCatchAllEmail != "hello@acme.test" {
		t.Fatalf("unexpected GetMailServerSettings: %+v", got)
	}

	err = c.UpdateMailServerSettings(t.Context(), MailServerSettingsPatch{
		DsnFromLocal:           "mailer@bad.com",
		DsnFromName:            "Mail Delivery Subsystem",
		RoleCatchAllEmail:      "admin@acme.test",
		MaxMessageSizeMB:       25,
		RemoteQueueExpiryHours: 96,
	})
	if err != nil {
		t.Fatalf("UpdateMailServerSettings: %v", err)
	}
	if dsnFrom != "'mailer@' + system('report_domain')" || maxMsgSize != "26214400" || catchAll != "admin@acme.test" || remoteExpire != "345600000" {
		t.Fatalf("unexpected pushed patch: dsnFrom=%q maxMsgSize=%q catchAll=%q remoteExpire=%q", dsnFrom, maxMsgSize, catchAll, remoteExpire)
	}
}

func TestSyncOutboundStrategyWithSystem(t *testing.T) {
	var capturedMatches map[string]any
	var capturedElse string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jmap" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"primaryAccounts": map[string]any{"urn:ietf:params:jmap:mail": "d333333"},
				"apiUrl":          "http://" + r.Host + "/jmap",
			})
			return
		}
		var req JMAPRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		resps := [][]any{}
		for _, mc := range req.MethodCalls {
			mName := mc[0].(string)
			args := mc[1].(map[string]any)
			id := mc[2].(string)
			switch mName {
			case "x:MtaOutboundStrategy/get":
				resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "list": []map[string]any{{"id": "s1"}}}, id})
			case "x:MtaOutboundStrategy/set":
				route := args["update"].(map[string]any)["s1"].(map[string]any)["route"].(map[string]any)
				capturedMatches = route["match"].(map[string]any)
				capturedElse = route["else"].(string)
				resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "updated": map[string]any{"s1": nil}}, id})
			case "x:Action/set":
				resps = append(resps, []any{mName, map[string]any{"accountId": "d333333", "created": map[string]any{"r": map[string]any{"id": "r1"}}}, id})
			default:
				resps = append(resps, []any{mName, map[string]any{"accountId": "d333333"}, id})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"methodResponses": resps})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "admin:pass", "", "")
	err := c.SyncOutboundStrategyWithSystem(
		t.Context(),
		map[string]string{"sales@acme.test": "brevo-sales"},
		"System Smarthost",
		[]string{"", "mailer-daemon@post.acme.test", "noreply-dmarc@post.acme.test", "mailer-daemon@post.acme.test"},
		"",
	)
	if err != nil {
		t.Fatalf("SyncOutboundStrategyWithSystem: %v", err)
	}
	if capturedElse != "'mx'" {
		t.Fatalf("expected fallback route 'mx', got %q", capturedElse)
	}
	// Expect: local (0), "" (1), mailer-daemon (2), noreply-dmarc (3), sales@acme.test (4)
	if len(capturedMatches) != 5 {
		t.Fatalf("expected 5 deterministic match rules, got %d: %+v", len(capturedMatches), capturedMatches)
	}
	m1 := capturedMatches["1"].(map[string]any)
	if m1["if"] != "sender == ''" || m1["then"] != "'system_smarthost'" {
		t.Fatalf("expected empty bounce return-path mapped to system_smarthost, got %+v", m1)
	}
	m3 := capturedMatches["3"].(map[string]any)
	if m3["if"] != "sender == 'noreply-dmarc@post.acme.test'" || m3["then"] != "'system_smarthost'" {
		t.Fatalf("expected DMARC sender mapped to system_smarthost, got %+v", m3)
	}
	m4 := capturedMatches["4"].(map[string]any)
	if m4["if"] != "sender == 'sales@acme.test'" || m4["then"] != "'brevo-sales'" {
		t.Fatalf("expected mailbox override preserved after system routes, got %+v", m4)
	}
}
