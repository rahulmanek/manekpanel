package main

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rahulmanek/manekpanel/internal/agent/rpc"
	"github.com/rahulmanek/manekpanel/internal/db"
)

//go:embed branding/*.svg
var embeddedBranding embed.FS

const maxBrandingSVGBytes = 128 * 1024

var blockedSVGTags = map[string]bool{
	"script":        true,
	"foreignobject": true,
	"iframe":        true,
	"object":        true,
	"embed":         true,
	"applet":        true,
	"base":          true,
	"link":          true,
	"meta":          true,
}

func defaultBrandingSVG(file string) string {
	b, err := embeddedBranding.ReadFile("branding/" + file)
	if err != nil {
		return ""
	}
	return string(b)
}

func validateSafeSVG(raw string) (string, error) {
	clean := strings.TrimSpace(strings.TrimPrefix(raw, "\xef\xbb\xbf"))
	if clean == "" {
		return "", fmt.Errorf("SVG file is empty")
	}
	if len(clean) > maxBrandingSVGBytes {
		return "", fmt.Errorf("SVG file exceeds 128 KB limit")
	}
	low := strings.ToLower(clean)
	if strings.Contains(low, "<!doctype") || strings.Contains(low, "<!entity") {
		return "", fmt.Errorf("SVG must not contain DOCTYPE or ENTITY declarations")
	}
	dec := xml.NewDecoder(strings.NewReader(clean))
	dec.Strict = true
	var sawRoot bool
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("invalid SVG XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.ProcInst:
			if !strings.EqualFold(t.Target, "xml") {
				return "", fmt.Errorf("disallowed processing instruction in SVG")
			}
		case xml.StartElement:
			tag := strings.ToLower(strings.TrimSpace(t.Name.Local))
			if !sawRoot {
				sawRoot = true
				if tag != "svg" {
					return "", fmt.Errorf("root XML element must be <svg>")
				}
			}
			if blockedSVGTags[tag] {
				return "", fmt.Errorf("disallowed SVG element <%s>", tag)
			}
			for _, attr := range t.Attr {
				aName := strings.ToLower(strings.TrimSpace(attr.Name.Local))
				aVal := strings.ToLower(strings.ReplaceAll(attr.Value, "\x00", ""))
				if strings.HasPrefix(aName, "on") {
					return "", fmt.Errorf("disallowed event attribute %q in SVG", attr.Name.Local)
				}
				for _, danger := range []string{"javascript:", "vbscript:", "data:text/html", "expression(", "@import"} {
					if strings.Contains(aVal, danger) {
						return "", fmt.Errorf("disallowed URI or script expression in SVG attribute %q", attr.Name.Local)
					}
				}
			}
		}
	}
	if !sawRoot {
		return "", fmt.Errorf("missing <svg> root element")
	}
	return clean, nil
}

type brandingAssetsState struct {
	FaviconSVG     string
	LogoLightSVG   string
	LogoDarkSVG    string
	HasCustomFav   bool
	HasCustomLight bool
	HasCustomDark  bool
	VersionHash    string
}

func (s *server) resolveBrandingAssets(ctx context.Context) brandingAssetsState {
	st := brandingAssetsState{
		FaviconSVG:   defaultBrandingSVG("favicon.svg"),
		LogoLightSVG: defaultBrandingSVG("logo-light.svg"),
		LogoDarkSVG:  defaultBrandingSVG("logo-dark.svg"),
		VersionHash:  "default",
	}
	if s.store == nil {
		return st
	}
	row, err := s.store.Q.GetSystemSettings(ctx)
	if err != nil {
		return st
	}
	if v := strings.TrimSpace(row.BrandFaviconSvg); v != "" {
		st.FaviconSVG = v
		st.HasCustomFav = true
	}
	if v := strings.TrimSpace(row.BrandLogoLightSvg); v != "" {
		st.LogoLightSVG = v
		st.HasCustomLight = true
	}
	if v := strings.TrimSpace(row.BrandLogoDarkSvg); v != "" {
		st.LogoDarkSVG = v
		st.HasCustomDark = true
	}
	if st.HasCustomFav || st.HasCustomLight || st.HasCustomDark {
		sum := sha256.Sum256([]byte(st.FaviconSVG + "\n" + st.LogoLightSVG + "\n" + st.LogoDarkSVG))
		st.VersionHash = hex.EncodeToString(sum[:6])
	}
	return st
}

func (s *server) syncAgentWebmailBranding(ctx context.Context, brandName, hostname string) {
	if s.agent == nil {
		return
	}
	assets := s.resolveBrandingAssets(ctx)
	_ = s.agent.UpdateWebmailBranding(ctx, rpc.WebmailBrandingParams{
		AppName:      brandName,
		Hostname:     hostname,
		FaviconSVG:   assets.FaviconSVG,
		LogoLightSVG: assets.LogoLightSVG,
		LogoDarkSVG:  assets.LogoDarkSVG,
	})
}

func (s *server) registerBrandingRoutes() {
	s.mux.HandleFunc("GET /api/v1/branding/{asset}", func(w http.ResponseWriter, r *http.Request) {
		assets := s.resolveBrandingAssets(r.Context())
		var body string
		switch r.PathValue("asset") {
		case "favicon.svg":
			body = assets.FaviconSVG
		case "logo-light.svg":
			body = assets.LogoLightSVG
		case "logo-dark.svg":
			body = assets.LogoDarkSVG
		default:
			http.NotFound(w, r)
			return
		}
		if body == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = io.WriteString(w, body)
	})

	huma.Register(s.api, huma.Operation{
		OperationID: "admin-branding-assets-update",
		Method:      http.MethodPut,
		Path:        "/api/v1/admin/branding-assets",
		Summary:     "Upload or reset custom SVG favicon and light/dark logos for the panel and webmail",
		Tags:        []string{"Admin Ops"},
	}, func(ctx context.Context, in *struct {
		Cookie string `header:"Cookie"`
		Body   struct {
			FaviconSVG     string `json:"favicon_svg,omitempty"`
			LogoLightSVG   string `json:"logo_light_svg,omitempty"`
			LogoDarkSVG    string `json:"logo_dark_svg,omitempty"`
			ResetFavicon   bool   `json:"reset_favicon,omitempty"`
			ResetLogoLight bool   `json:"reset_logo_light,omitempty"`
			ResetLogoDark  bool   `json:"reset_logo_dark,omitempty"`
		}
	}) (*struct {
		Body struct {
			Saved              bool   `json:"saved"`
			HasCustomFavicon   bool   `json:"has_custom_favicon"`
			HasCustomLogoLight bool   `json:"has_custom_logo_light"`
			HasCustomLogoDark  bool   `json:"has_custom_logo_dark"`
			BrandingVersion    string `json:"branding_version"`
		}
	}, error) {
		u, err := s.requireRole(ctx, in.Cookie, "owner", "admin")
		if err != nil {
			return nil, err
		}
		params := db.UpdatePlatformBrandingAssetsParams{}
		parseSlot := func(raw string, reset bool, label string) (bool, string, error) {
			if reset {
				return true, "", nil
			}
			if strings.TrimSpace(raw) == "" {
				return false, "", nil
			}
			clean, vErr := validateSafeSVG(raw)
			if vErr != nil {
				return false, "", huma.Error400BadRequest(fmt.Sprintf("invalid %s: %v", label, vErr))
			}
			return true, clean, nil
		}
		if params.ApplyFavicon, params.FaviconSvg, err = parseSlot(in.Body.FaviconSVG, in.Body.ResetFavicon, "favicon SVG"); err != nil {
			return nil, err
		}
		if params.ApplyLogoLight, params.LogoLightSvg, err = parseSlot(in.Body.LogoLightSVG, in.Body.ResetLogoLight, "light logo SVG"); err != nil {
			return nil, err
		}
		if params.ApplyLogoDark, params.LogoDarkSvg, err = parseSlot(in.Body.LogoDarkSVG, in.Body.ResetLogoDark, "dark logo SVG"); err != nil {
			return nil, err
		}
		if params.ApplyFavicon || params.ApplyLogoLight || params.ApplyLogoDark {
			if _, dbErr := s.store.Q.UpdatePlatformBrandingAssets(ctx, params); dbErr != nil {
				return nil, huma.Error400BadRequest(dbErr.Error())
			}
		}
		s.syncAgentWebmailBranding(ctx, s.effectiveBrandName(ctx), s.effectiveHostname(ctx))
		assets := s.resolveBrandingAssets(ctx)
		s.audit(ctx, &u.ID, "admin.branding_assets_update", "server", s.effectiveHostname(ctx), map[string]any{
			"favicon_custom":    assets.HasCustomFav,
			"logo_light_custom": assets.HasCustomLight,
			"logo_dark_custom":  assets.HasCustomDark,
			"version":           assets.VersionHash,
		})
		out := &struct {
			Body struct {
				Saved              bool   `json:"saved"`
				HasCustomFavicon   bool   `json:"has_custom_favicon"`
				HasCustomLogoLight bool   `json:"has_custom_logo_light"`
				HasCustomLogoDark  bool   `json:"has_custom_logo_dark"`
				BrandingVersion    string `json:"branding_version"`
			}
		}{}
		out.Body.Saved = true
		out.Body.HasCustomFavicon = assets.HasCustomFav
		out.Body.HasCustomLogoLight = assets.HasCustomLight
		out.Body.HasCustomLogoDark = assets.HasCustomDark
		out.Body.BrandingVersion = assets.VersionHash
		return out, nil
	})
}
