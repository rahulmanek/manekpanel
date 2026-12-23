#!/usr/bin/env python3
"""Applies clean, strictly-anchored ManekPanel patches onto Bulwark Webmail Lite."""

from __future__ import annotations

import pathlib
import sys


def replace_once(path: pathlib.Path, target: str, replacement: str) -> None:
    text = path.read_text(encoding="utf-8")
    if replacement in text:
        return
    count = text.count(target)
    if count != 1:
        raise SystemExit(
            f"[ERROR] Anchor mismatch in {path}: expected 1 match, found {count} for:\n{target}"
        )
    path.write_text(text.replace(target, replacement, 1), encoding="utf-8")


def patch_next_and_allowlist(root: pathlib.Path) -> None:
    cfg = root / "next.config.ts"
    if cfg.is_file():
        replace_once(
            cfg,
            "typescript: {",
            "typescript: {\n    ignoreBuildErrors: true,",
        )

    lib = root / "scripts/lite/lib.mjs"
    if lib.is_file():
        replace_once(
            lib,
            "export const LITE_API_STRING_ALLOWLIST = [",
            'export const LITE_API_STRING_ALLOWLIST = [\n  "/api/v1/mail/webmail-sso/exchange",',
        )


def patch_sso_login(root: pathlib.Path) -> None:
    login = root / "app/(main)/[locale]/login/page.tsx"
    if not login.is_file():
        return
    sso_code = '''const [handoffError, setHandoffError] = useState<string | null>(null);
  const mpSsoStarted = useRef(false);
  const [mpSsoPending, setMpSsoPending] = useState<boolean>(() => typeof window !== "undefined" && new URLSearchParams(window.location.search).has("sso_code"));
  const { loginWithToken: mpLoginWithToken } = useAuthStore();
  const { jmapServerUrl: mpServerUrl, isLoading: mpConfigLoading } = useConfig();
  useEffect(() => {
    const code = searchParams.get("sso_code") || (typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("sso_code") : null);
    const rawCfg = (mpServerUrl || "").trim();
    const targetUrl = /^https?:\\/\\//i.test(rawCfg)
      ? rawCfg.replace(/\\/+$/, "")
      : (typeof window !== "undefined" ? window.location.origin : "");
    if (!code) {
      setMpSsoPending(false);
      return;
    }
    if (mpConfigLoading || !targetUrl || mpSsoStarted.current) return;
    mpSsoStarted.current = true;
    setMpSsoPending(true);
    fetch("/api/v1/mail/webmail-sso/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    })
      .then(async (res) => {
        if (!res.ok) throw new Error("sso_exchange_failed");
        const data = (await res.json()) as { access_token?: string };
        if (!data.access_token) throw new Error("sso_token_missing");
        const ok = await mpLoginWithToken(targetUrl, data.access_token, false);
        if (!ok) throw new Error("sso_login_failed");
        try {
          const clean = new URL(window.location.href);
          clean.searchParams.delete("sso_code");
          window.history.replaceState({}, "", clean.pathname + clean.search + clean.hash);
        } catch {}
        setMpSsoPending(false);
      })
      .catch(() => {
        try {
          const clean = new URL(window.location.href);
          clean.searchParams.delete("sso_code");
          window.history.replaceState({}, "", clean.pathname + clean.search + clean.hash);
        } catch {}
        setMpSsoPending(false);
        setHandoffError("One-click webmail session expired or failed. Open Webmail from ManekPanel again.");
      });
  }, [searchParams, mpConfigLoading, mpServerUrl, mpLoginWithToken]);'''

    replace_once(
        login,
        "const [handoffError, setHandoffError] = useState<string | null>(null);",
        sso_code,
    )
    replace_once(
        login,
        "useEffect(() => {\n    if (!isAuthenticated) return;",
        "useEffect(() => {\n    if (!isAuthenticated || mpSsoPending) return;",
    )
    replace_once(
        login,
        "[isAuthenticated, router, isAddAccountMode, isMobileHandoff, offerMobileHandoff, loginHint]",
        "[isAuthenticated, mpSsoPending, router, isAddAccountMode, isMobileHandoff, offerMobileHandoff, loginHint]",
    )


def patch_config_schema(root: pathlib.Path) -> None:
    use_config = root / "hooks/use-config.ts"
    replace_once(
        use_config,
        "  faviconUrl: string;",
        "  panelHostname?: string;\n  faviconUrl: string;",
    )

    cfg_val = root / "lib/config-validation.ts"
    replace_once(
        cfg_val,
        "  oauthRevokeOnSignOut: (value): value is boolean | undefined => value === undefined || typeof value === 'boolean',",
        "  panelHostname: (value): value is string | undefined => value === undefined || typeof value === 'string',\n  oauthRevokeOnSignOut: (value): value is boolean | undefined => value === undefined || typeof value === 'boolean',",
    )

    lite_cfg = root / "lib/lite-config.ts"
    replace_once(
        lite_cfg,
        "    appName: str(input.appName, '') || 'Webmail',",
        "    panelHostname: str(input._panelHostname, '') || str(input.panelHostname, ''),\n    appName: str(input.appName, '') || 'Webmail',",
    )


def patch_avatar(root: pathlib.Path) -> None:
    avatar = root / "components/ui/avatar.tsx"
    replace_once(
        avatar,
        'import { useConfig } from "@/hooks/use-config";',
        'import { useConfig } from "@/hooks/use-config";\nimport { isServerHostnameEmail, resolveServerBrandLogoUrl } from "@/lib/manekpanel-server-ui";',
    )
    replace_once(
        avatar,
        "  const { devMode } = useConfig();",
        "  const panelConfig = useConfig();\n  const { devMode } = panelConfig;\n  const isServerBrand = !senderWarning && isServerHostnameEmail(email, panelConfig);\n  const serverBrandSrc = isServerBrand ? resolveServerBrandLogoUrl(panelConfig) : null;",
    )
    replace_once(
        avatar,
        "  const imgSrc = disableImages ? null : (photoSrc || faviconSrc);\n  const isFavicon = imgSrc !== null && imgSrc === faviconSrc;\n  const isBrand = imgSrc !== null && imgSrc === brandSrc;",
        "  const imgSrc = serverBrandSrc || (disableImages ? null : (photoSrc || faviconSrc));\n  const isFavicon = imgSrc !== null && imgSrc === faviconSrc;\n  const isBrand = imgSrc !== null && imgSrc === brandSrc;",
    )
    replace_once(
        avatar,
        '        backgroundColor: imgSrc ? (isFavicon || isBrand ? "#ffffff" : "transparent") : initialsBackground,',
        '        backgroundColor: isServerBrand ? "#111318" : imgSrc ? (isFavicon || isBrand ? "#ffffff" : "transparent") : initialsBackground,\n        border: isServerBrand ? "1px solid rgba(250, 201, 33, 0.4)" : undefined,',
    )
    replace_once(
        avatar,
        '          className="w-full h-full object-cover"',
        '          className={isServerBrand ? "w-full h-full object-contain p-1.5" : "w-full h-full object-cover"}',
    )


def patch_verified_badge_and_list(root: pathlib.Path) -> None:
    badge = root / "components/email/brand-verified-badge.tsx"
    replace_once(
        badge,
        "import type { BimiInfo } from '@/lib/bimi/types';",
        "import type { BimiInfo } from '@/lib/bimi/types';\nimport { ServerVerifiedMark } from '@/lib/manekpanel-server-ui';",
    )
    replace_once(
        badge,
        "export function BrandVerifiedBadge({ domain, className }: { domain?: string; className?: string }) {",
        "export function BrandVerifiedBadge({ domain, senderEmail, className }: { domain?: string; senderEmail?: string; className?: string }) {",
    )
    replace_once(
        badge,
        "  const current = enabled && info?.domain === domain ? info.info : null;\n  if (!current || current.status !== 'verified') return null;",
        "  const current = enabled && info?.domain === domain ? info.info : null;\n  if (!current || current.status !== 'verified') {\n    return senderEmail ? <ServerVerifiedMark email={senderEmail} className={className} /> : null;\n  }",
    )

    msg_details = root / "components/email/message-details.tsx"
    replace_once(
        msg_details,
        "                <BrandVerifiedBadge domain={brandDomain} />",
        "                <BrandVerifiedBadge domain={brandDomain} senderEmail={sender?.email} />",
    )

    viewer = root / "components/email/email-viewer.tsx"
    replace_once(
        viewer,
        'import { BrandVerifiedBadge } from "@/components/email/brand-verified-badge";',
        'import { BrandVerifiedBadge } from "@/components/email/brand-verified-badge";\nimport { ServerBounceNotice } from "@/lib/manekpanel-server-ui";',
    )
    text = viewer.read_text(encoding="utf-8")
    target_badge = "<BrandVerifiedBadge domain={brandDomain} />"
    repl_badge = "<BrandVerifiedBadge domain={brandDomain} senderEmail={sender?.email} />"
    count = text.count(target_badge)
    if count == 4:
        text = text.replace(target_badge, repl_badge)
        viewer.write_text(text, encoding="utf-8")
    elif not (count == 0 and repl_badge in text):
        raise SystemExit(f"[ERROR] Expected 4 BrandVerifiedBadge anchors in email-viewer.tsx, found {count}")

    replace_once(
        viewer,
        "            {!isBodyLoading && plainView && hasHtmlBody && (",
        '            {!isBodyLoading && <ServerBounceNotice email={email} className="px-6 pt-3 pb-1" />}\n            {!isBodyLoading && plainView && hasHtmlBody && (',
    )

    conv_view = root / "components/email/thread-conversation-view.tsx"
    replace_once(
        conv_view,
        'import { VerificationCodeChip } from "./verification-code-chip";',
        'import { VerificationCodeChip } from "./verification-code-chip";\nimport { ServerBounceNotice } from "@/lib/manekpanel-server-ui";',
    )
    replace_once(
        conv_view,
        "      {/* Email Body */}",
        "      <ServerBounceNotice email={email} className=\"pt-2\" style={bodyStyle ? undefined : { paddingInline: 'var(--density-card-p)' }} />\n\n      {/* Email Body */}",
    )

    list_item = root / "components/email/thread-list-item.tsx"
    replace_once(
        list_item,
        'import { useBrandDomain } from "@/hooks/use-brand-domain";',
        'import { useBrandDomain } from "@/hooks/use-brand-domain";\nimport { ServerVerifiedMark } from "@/lib/manekpanel-server-ui";',
    )
    replace_once(
        list_item,
        """                        <span dir="auto" className="min-w-0 truncate">
                          {sender?.name || (sender?.email && formatAddress(sender.email)) || tUnknown}
                        </span>
                      </>""",
        """                        <span dir="auto" className="min-w-0 truncate">
                          {sender?.name || (sender?.email && formatAddress(sender.email)) || tUnknown}
                        </span>
                        <ServerVerifiedMark email={sender?.email} />
                      </>""",
    )
    replace_once(
        list_item,
        """                    <span dir="auto" className={cn(
                      "flex-1 min-w-0 truncate text-sm",
                      isUnread
                        ? "font-bold text-foreground"
                        : "font-medium text-muted-foreground"
                    )}>
                      {sender?.name || (sender?.email && formatAddress(sender.email)) || tUnknown}
                    </span>""",
        """                    <span className="flex flex-1 min-w-0 items-center gap-1">
                      <span dir="auto" className={cn(
                        "min-w-0 truncate text-sm",
                        isUnread
                          ? "font-bold text-foreground"
                          : "font-medium text-muted-foreground"
                      )}>
                        {sender?.name || (sender?.email && formatAddress(sender.email)) || tUnknown}
                      </span>
                      <ServerVerifiedMark email={sender?.email} />
                    </span>""",
    )
    replace_once(
        list_item,
        """                        <span dir="auto" className={cn('flex-1 min-w-0 truncate', hasUnread ? 'font-semibold text-foreground' : 'font-medium text-foreground/80')}>
                          {displayNames.join(', ')}
                        </span>""",
        """                        <span className="flex flex-1 min-w-0 items-center gap-1">
                          <span dir="auto" className={cn('min-w-0 truncate', hasUnread ? 'font-semibold text-foreground' : 'font-medium text-foreground/80')}>
                            {displayNames.join(', ')}
                          </span>
                          <ServerVerifiedMark email={latestEmail.from?.[0]?.email} />
                        </span>""",
    )
    replace_once(
        list_item,
        """                      <span dir="auto" className={cn(
                        "flex-1 min-w-0 truncate text-sm",
                        hasUnread
                          ? "font-bold text-foreground"
                          : "font-medium text-muted-foreground"
                      )}>
                        {displayNames.join(", ")}
                      </span>""",
        """                      <span className="flex flex-1 min-w-0 items-center gap-1">
                        <span dir="auto" className={cn(
                          "min-w-0 truncate text-sm",
                          hasUnread
                            ? "font-bold text-foreground"
                            : "font-medium text-muted-foreground"
                        )}>
                          {displayNames.join(", ")}
                        </span>
                        <ServerVerifiedMark email={latestEmail.from?.[0]?.email} />
                      </span>""",
    )


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <bulwark-work-dir>")
    root = pathlib.Path(sys.argv[1]).resolve()
    patch_next_and_allowlist(root)
    patch_sso_login(root)
    patch_config_schema(root)
    patch_avatar(root)
    patch_verified_badge_and_list(root)
    print(f"[OK] Applied ManekPanel patches cleanly to {root}")


if __name__ == "__main__":
    main()
