package cpanel

import (
	"bufio"
	"context"
	"crypto/sha1"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	_ "modernc.org/sqlite"
)

// ExtractRoundcubeSQLiteFile reads identities, contacts, and contact groups from a local copy of a Roundcube `.rcube.db` SQLite file.
func ExtractRoundcubeSQLiteFile(ctx context.Context, dbPath, expectedEmail string) (identities []RoundcubeIdentity, contacts []RoundcubeContact, err error) {
	sq, err := sql.Open("sqlite", dbPath+"?mode=ro")
	if err != nil {
		return nil, nil, err
	}
	defer sq.Close()

	// Find target user_id(s) matching expectedEmail (or all non-empty if single-user SQLite).
	userIDs := make([]int64, 0, 2)
	uRows, err := sq.QueryContext(ctx, `SELECT user_id, username FROM users`)
	if err == nil {
		defer uRows.Close()
		var allUIDs []int64
		for uRows.Next() {
			var uid int64
			var uname string
			if err := uRows.Scan(&uid, &uname); err == nil {
				allUIDs = append(allUIDs, uid)
				uname = strings.ToLower(strings.TrimSpace(uname))
				if expectedEmail == "" || uname == strings.ToLower(strings.TrimSpace(expectedEmail)) {
					userIDs = append(userIDs, uid)
				}
			}
		}
		if len(userIDs) == 0 && len(allUIDs) == 1 {
			userIDs = allUIDs
		}
	}

	// Identities
	identQuery := `SELECT COALESCE(name,''), COALESCE(email,''), COALESCE("reply-to",''), COALESCE(bcc,''), COALESCE(signature,''), COALESCE(html_signature,0), COALESCE(standard,0) FROM identities WHERE del = 0`
	if len(userIDs) > 0 {
		identQuery += fmt.Sprintf(" AND user_id IN (%s)", joinInt64s(userIDs))
	}
	identQuery += ` ORDER BY standard DESC, identity_id ASC`
	if iRows, qErr := sq.QueryContext(ctx, identQuery); qErr == nil {
		defer iRows.Close()
		for iRows.Next() {
			var idn RoundcubeIdentity
			var htmlInt, stdInt int
			if sErr := iRows.Scan(&idn.Name, &idn.Email, &idn.ReplyTo, &idn.Bcc, &idn.Signature, &htmlInt, &stdInt); sErr == nil {
				idn.Email = strings.ToLower(strings.TrimSpace(idn.Email))
				if idn.Email == "" {
					idn.Email = expectedEmail
				}
				idn.HTMLSignature = htmlInt != 0
				idn.IsStandard = stdInt != 0
				identities = append(identities, idn)
			}
		}
	}

	// Contact group memberships
	groupMap := make(map[int64][]string)
	gQuery := `SELECT m.contact_id, g.name FROM contactgroupmembers m JOIN contactgroups g ON g.contactgroup_id = m.contactgroup_id WHERE g.del = 0`
	if len(userIDs) > 0 {
		gQuery += fmt.Sprintf(" AND g.user_id IN (%s)", joinInt64s(userIDs))
	}
	if gRows, qErr := sq.QueryContext(ctx, gQuery); qErr == nil {
		defer gRows.Close()
		for gRows.Next() {
			var cid int64
			var gname string
			if sErr := gRows.Scan(&cid, &gname); sErr == nil {
				gname = strings.TrimSpace(gname)
				if gname != "" {
					groupMap[cid] = append(groupMap[cid], gname)
				}
			}
		}
	}

	// Contacts
	seenAddr := make(map[string]bool)
	cQuery := `SELECT contact_id, COALESCE(name,''), COALESCE(email,''), COALESCE(firstname,''), COALESCE(surname,''), COALESCE(vcard,'') FROM contacts WHERE del = 0`
	if len(userIDs) > 0 {
		cQuery += fmt.Sprintf(" AND user_id IN (%s)", joinInt64s(userIDs))
	}
	cQuery += ` ORDER BY contact_id ASC`
	if cRows, qErr := sq.QueryContext(ctx, cQuery); qErr == nil {
		defer cRows.Close()
		for cRows.Next() {
			var cid int64
			var name, emailCol, first, last, vcard string
			if sErr := cRows.Scan(&cid, &name, &emailCol, &first, &last, &vcard); sErr == nil {
				c := BuildRoundcubeContact(name, emailCol, first, last, vcard, groupMap[cid], expectedEmail)
				if c.FullName != "" || len(c.Emails) > 0 || len(c.Phones) > 0 {
					for _, em := range c.Emails {
						seenAddr[strings.ToLower(em.Value)] = true
					}
					contacts = append(contacts, c)
				}
			}
		}
	}

	// Collected Recipients / Autocomplete addresses (Roundcube 1.5+ collected_addresses table)
	caQuery := `SELECT COALESCE(name,''), COALESCE(email,'') FROM collected_addresses`
	if len(userIDs) > 0 {
		caQuery += fmt.Sprintf(" WHERE user_id IN (%s)", joinInt64s(userIDs))
	}
	caQuery += ` ORDER BY address_id ASC`
	if caRows, qErr := sq.QueryContext(ctx, caQuery); qErr == nil {
		defer caRows.Close()
		for caRows.Next() {
			var name, emailCol string
			if sErr := caRows.Scan(&name, &emailCol); sErr == nil {
				normEm := strings.ToLower(strings.TrimSpace(emailCol))
				if normEm == "" || !strings.Contains(normEm, "@") || seenAddr[normEm] {
					continue
				}
				seenAddr[normEm] = true
				c := BuildRoundcubeContact(name, normEm, "", "", "", []string{"Collected Recipients"}, expectedEmail)
				if c.FullName != "" || len(c.Emails) > 0 {
					contacts = append(contacts, c)
				}
			}
		}
	}

	return identities, contacts, nil
}

// ExtractRoundcubeMySQLOverSSH queries global MySQL/MariaDB `roundcube` DB read-only and returns maps keyed by lowercase user email.
func ExtractRoundcubeMySQLOverSSH(ctx context.Context, conn *SSHClient) (identByEmail map[string][]RoundcubeIdentity, contactsByEmail map[string][]RoundcubeContact, backendOK bool) {
	identByEmail = make(map[string][]RoundcubeIdentity)
	contactsByEmail = make(map[string][]RoundcubeContact)

	// Use mysql --batch --raw with TO_BASE64() so tabs and newlines in signatures or vCards do not break TSV parsing.
	identSQL := `SELECT LOWER(u.username), TO_BASE64(COALESCE(i.name,'')), TO_BASE64(LOWER(COALESCE(i.email,''))), TO_BASE64(COALESCE(i.` + "`reply-to`" + `,'')), TO_BASE64(COALESCE(i.bcc,'')), TO_BASE64(COALESCE(i.signature,'')), i.html_signature, i.standard FROM identities i JOIN users u ON u.user_id = i.user_id WHERE i.del = 0 ORDER BY u.username, i.standard DESC, i.identity_id ASC;`
	outIdent, _, err := conn.RunCommand(ctx, `mysql -N -B --raw roundcube -e '`+strings.ReplaceAll(identSQL, `'`, `'\''`)+`'`)
	if err != nil {
		// Try with --defaults-file=/root/.my.cnf fallback already automatic in mysql, or DB might simply not be MySQL.
		return identByEmail, contactsByEmail, false
	}

	sc := bufio.NewScanner(strings.NewReader(outIdent))
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) < 8 {
			continue
		}
		userEmail := strings.ToLower(strings.TrimSpace(cols[0]))
		if userEmail == "" {
			continue
		}
		idn := RoundcubeIdentity{
			Name:          decodeSQLBase64(cols[1]),
			Email:         strings.ToLower(strings.TrimSpace(decodeSQLBase64(cols[2]))),
			ReplyTo:       decodeSQLBase64(cols[3]),
			Bcc:           decodeSQLBase64(cols[4]),
			Signature:     decodeSQLBase64(cols[5]),
			HTMLSignature: strings.TrimSpace(cols[6]) == "1",
			IsStandard:    strings.TrimSpace(cols[7]) == "1",
		}
		if idn.Email == "" {
			idn.Email = userEmail
		}
		identByEmail[userEmail] = append(identByEmail[userEmail], idn)
	}

	groupMap := make(map[string][]string) // key: userEmail|contact_id
	grpSQL := `SELECT CONCAT(LOWER(u.username), '|', m.contact_id), TO_BASE64(g.name) FROM contactgroupmembers m JOIN contactgroups g ON g.contactgroup_id = m.contactgroup_id JOIN users u ON u.user_id = g.user_id WHERE g.del = 0;`
	if outGrp, _, gErr := conn.RunCommand(ctx, `mysql -N -B --raw roundcube -e '`+grpSQL+`'`); gErr == nil {
		gsc := bufio.NewScanner(strings.NewReader(outGrp))
		for gsc.Scan() {
			cols := strings.Split(gsc.Text(), "\t")
			if len(cols) >= 2 {
				gname := strings.TrimSpace(decodeSQLBase64(cols[1]))
				if gname != "" {
					groupMap[cols[0]] = append(groupMap[cols[0]], gname)
				}
			}
		}
	}

	contSQL := `SELECT LOWER(u.username), c.contact_id, TO_BASE64(COALESCE(c.name,'')), TO_BASE64(COALESCE(c.email,'')), TO_BASE64(COALESCE(c.firstname,'')), TO_BASE64(COALESCE(c.surname,'')), TO_BASE64(COALESCE(c.vcard,'')) FROM contacts c JOIN users u ON u.user_id = c.user_id WHERE c.del = 0 ORDER BY c.contact_id ASC;`
	if outCont, _, cErr := conn.RunCommand(ctx, `mysql -N -B --raw roundcube -e '`+contSQL+`'`); cErr == nil {
		csc := bufio.NewScanner(strings.NewReader(outCont))
		csc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for csc.Scan() {
			cols := strings.Split(csc.Text(), "\t")
			if len(cols) < 7 {
				continue
			}
			userEmail := strings.ToLower(strings.TrimSpace(cols[0]))
			cid := strings.TrimSpace(cols[1])
			c := BuildRoundcubeContact(
				decodeSQLBase64(cols[2]),
				decodeSQLBase64(cols[3]),
				decodeSQLBase64(cols[4]),
				decodeSQLBase64(cols[5]),
				decodeSQLBase64(cols[6]),
				groupMap[userEmail+"|"+cid],
				userEmail,
			)
			if c.FullName != "" || len(c.Emails) > 0 || len(c.Phones) > 0 {
				contactsByEmail[userEmail] = append(contactsByEmail[userEmail], c)
			}
		}
	}

	return identByEmail, contactsByEmail, true
}

// BuildRoundcubeContact normalizes Roundcube SQL columns + vCard text into a structured RoundcubeContact.
func BuildRoundcubeContact(name, emailCol, first, last, rawVCard string, groups []string, ownerEmail string) RoundcubeContact {
	c := RoundcubeContact{
		FullName:  strings.TrimSpace(name),
		FirstName: strings.TrimSpace(first),
		LastName:  strings.TrimSpace(last),
		Groups:    dedupeStrings(groups),
		RawVCard:  rawVCard,
	}

	seenEmails := make(map[string]bool)
	addEmail := func(typ, val string) {
		val = strings.ToLower(strings.TrimSpace(val))
		if val == "" || !strings.Contains(val, "@") || seenEmails[val] {
			return
		}
		seenEmails[val] = true
		c.Emails = append(c.Emails, ContactTypedVal{Type: strings.ToLower(strings.TrimSpace(typ)), Value: val})
	}
	seenPhones := make(map[string]bool)
	addPhone := func(typ, val string) {
		val = strings.TrimSpace(val)
		if val == "" || seenPhones[val] {
			return
		}
		seenPhones[val] = true
		c.Phones = append(c.Phones, ContactTypedVal{Type: strings.ToLower(strings.TrimSpace(typ)), Value: val})
	}

	// Parse emails from Roundcube's comma-separated `email` summary column first.
	for _, em := range strings.Split(emailCol, ",") {
		addEmail("other", em)
	}

	// Parse unfolded vCard lines for UID, FN, N, EMAIL, TEL, ORG, TITLE, URL, NOTE, NICKNAME.
	if rawVCard != "" {
		unfolded := strings.ReplaceAll(rawVCard, "\r\n ", "")
		unfolded = strings.ReplaceAll(unfolded, "\r\n\t", "")
		unfolded = strings.ReplaceAll(unfolded, "\n ", "")
		unfolded = strings.ReplaceAll(unfolded, "\r\n", "\n")
		for _, line := range strings.Split(unfolded, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			propPart, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val = unescapeVCardValue(val)
			segs := strings.Split(propPart, ";")
			propName := strings.ToUpper(strings.TrimSpace(segs[0]))
			// Strip item1. prefix in Apple/Roundcube vCards
			if dot := strings.IndexByte(propName, '.'); dot >= 0 {
				propName = propName[dot+1:]
			}
			typParam := extractVCardType(segs[1:])
			switch propName {
			case "UID":
				if c.UID == "" {
					c.UID = strings.TrimSpace(val)
				}
			case "FN":
				if c.FullName == "" {
					c.FullName = strings.TrimSpace(val)
				}
			case "N":
				parts := strings.Split(val, ";")
				if len(parts) > 0 && c.LastName == "" {
					c.LastName = strings.TrimSpace(parts[0])
				}
				if len(parts) > 1 && c.FirstName == "" {
					c.FirstName = strings.TrimSpace(parts[1])
				}
				if len(parts) > 2 && c.MiddleName == "" {
					c.MiddleName = strings.TrimSpace(parts[2])
				}
			case "NICKNAME":
				if c.Nickname == "" {
					c.Nickname = strings.TrimSpace(val)
				}
			case "ORG":
				if c.Organization == "" {
					c.Organization = strings.Trim(strings.ReplaceAll(val, ";", " "), " ")
				}
			case "TITLE":
				if c.Title == "" {
					c.Title = strings.TrimSpace(val)
				}
			case "EMAIL":
				addEmail(typParam, val)
			case "TEL":
				addPhone(typParam, val)
			case "URL":
				v := strings.TrimSpace(val)
				if v != "" {
					c.Websites = append(c.Websites, v)
				}
			case "NOTE":
				if c.Notes == "" {
					c.Notes = val
				}
			case "CATEGORIES":
				for _, cat := range strings.Split(val, ",") {
					cat = strings.TrimSpace(cat)
					if cat != "" {
						c.Groups = append(c.Groups, cat)
					}
				}
			}
		}
	}

	c.Groups = dedupeStrings(c.Groups)
	c.Websites = dedupeStrings(c.Websites)

	if c.FullName == "" {
		c.FullName = strings.TrimSpace(c.FirstName + " " + c.LastName)
	}
	if c.FullName == "" && len(c.Emails) > 0 {
		c.FullName = c.Emails[0].Value
	}
	if c.UID == "" {
		sum := sha1.Sum([]byte(ownerEmail + "|" + c.FullName + "|" + emailCol))
		c.UID = "rc-" + hex.EncodeToString(sum[:12])
	}
	return c
}

func extractVCardType(params []string) string {
	for _, p := range params {
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "TYPE") {
			for _, t := range strings.Split(v, ",") {
				t = strings.ToLower(strings.TrimSpace(t))
				if t != "" && t != "internet" && t != "pref" && t != "voice" {
					return t
				}
			}
		}
	}
	return ""
}

func unescapeVCardValue(v string) string {
	v = strings.ReplaceAll(v, `\n`, "\n")
	v = strings.ReplaceAll(v, `\N`, "\n")
	v = strings.ReplaceAll(v, `\,`, ",")
	v = strings.ReplaceAll(v, `\;`, ";")
	v = strings.ReplaceAll(v, `\\`, `\`)
	return v
}

func decodeSQLBase64(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == `\N` || strings.EqualFold(s, "NULL") {
		return ""
	}
	// Remove whitespace inside MySQL wrapped TO_BASE64 output
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	b, err := json.Marshal(clean)
	_ = b
	decoded, err := decodeBase64Flex(clean)
	if err != nil {
		return s
	}
	return string(decoded)
}

func joinInt64s(vals []int64) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%d", v)
	}
	return strings.Join(parts, ",")
}

var (
	htmlTagRe = regexp.MustCompile(`<[^>]*>`)
	imgTagRe  = regexp.MustCompile(`(?i)<img\b`)
)

// HasNonEmptySignature reports whether a Roundcube identity signature contains visible content.
func HasNonEmptySignature(sig string, isHTML bool) bool {
	trimmed := strings.TrimSpace(sig)
	if trimmed == "" {
		return false
	}
	if !isHTML {
		return true
	}
	if imgTagRe.MatchString(trimmed) {
		return true
	}
	plain := htmlTagRe.ReplaceAllString(trimmed, " ")
	plain = strings.ReplaceAll(plain, "&nbsp;", " ")
	plain = strings.ReplaceAll(plain, "\u00a0", " ")
	return strings.TrimSpace(plain) != ""
}

// CountSignatures counts Roundcube identities that have a non-empty signature.
func CountSignatures(idns []RoundcubeIdentity) int {
	n := 0
	for _, idn := range idns {
		if HasNonEmptySignature(idn.Signature, idn.HTMLSignature) {
			n++
		}
	}
	return n
}
