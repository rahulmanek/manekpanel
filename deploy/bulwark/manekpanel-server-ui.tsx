"use client";

import React, { useMemo } from "react";
import { BadgeCheck, AlertTriangle, Clock } from "@/components/icons";
import { useConfig, type ConfigData } from "@/hooks/use-config";
import { useThemeStore } from "@/stores/theme-store";
import { withBasePath } from "@/lib/browser-navigation";
import { verificationCodeBodyText } from "@/lib/verification-code";
import type { Email } from "@/lib/jmap/types";
import { cn } from "@/lib/utils";

/**
 * Resolves the configured server hostname (from `_panelHostname` in config.json
 * or fallback to `jmapServerUrl`'s hostname) in lowercase.
 */
export function resolvePanelHostname(config?: Partial<ConfigData> | null): string {
  const direct = (config?.panelHostname ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (direct) return direct;
  const rawUrl = (config?.jmapServerUrl ?? "").trim();
  if (rawUrl) {
    try {
      return new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return "";
    }
  }
  return "";
}

/**
 * Extracts the domain part after `@` and checks whether the sender belongs to
 * the panel's server hostname (matching any localpart before `@`, e.g.
 * `MAILER-DAEMON@host`, `postmaster@host`, `noreply-dmarc@host`, etc.).
 */
export function isServerHostnameEmail(email?: string | null, config?: Partial<ConfigData> | null): boolean {
  const raw = (email ?? "").trim();
  const atIdx = raw.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === raw.length - 1) return false;
  const senderDomain = raw.slice(atIdx + 1).replace(/>+$/, "").trim().toLowerCase();
  const panelHost = resolvePanelHostname(config);
  return panelHost !== "" && senderDomain === panelHost;
}

/**
 * Returns theme-aware brand logo URL and badge surface colors when the sender
 * belongs to the panel's server hostname (`* @panelHostname`).
 * Uses `appLogoLightUrl` (dark ink on white) in light theme and `appLogoDarkUrl`
 * (white ink on dark surface) in dark theme so contrast stays crisp in both modes.
 */
export function useServerBrandAvatar(
  email?: string | null,
  senderWarning?: unknown,
): { src: string; backgroundColor: string; border: string } | null {
  const config = useConfig();
  const resolvedTheme = useThemeStore((s) => s.resolvedTheme);
  if (senderWarning || !isServerHostnameEmail(email, config)) return null;

  const isDark = resolvedTheme === "dark";
  const rawSrc = isDark
    ? config.appLogoDarkUrl || config.loginLogoDarkUrl || config.faviconUrl || "/branding/logo-dark.svg"
    : config.appLogoLightUrl || config.loginLogoLightUrl || config.faviconUrl || "/branding/logo-light.svg";

  return {
    src: withBasePath(rawSrc.trim()),
    backgroundColor: isDark ? "#111318" : "#ffffff",
    border: isDark ? "1px solid rgba(250, 201, 33, 0.4)" : "1px solid rgba(15, 23, 42, 0.14)",
  };
}

/**
 * Verified checkmark shown beside official server senders (`* @panelHostname`)
 * in message lists, conversation cards, and email reader headers.
 */
export function ServerVerifiedMark({
  email,
  className,
}: {
  email?: string | null;
  className?: string;
}) {
  const config = useConfig();
  if (!isServerHostnameEmail(email, config)) return null;

  const host = resolvePanelHostname(config);
  const label = `Verified message from ${host || "this mail server"}`;

  return (
    <span
      className={cn("inline-flex shrink-0 items-center", className)}
      title={label}
      aria-label={label}
      data-server-verified=""
    >
      <BadgeCheck className="h-4 w-4 text-sky-500 dark:text-sky-400" aria-hidden="true" />
    </span>
  );
}

interface BounceExplanation {
  kind: "bounce" | "delay";
  title: string;
  summary: string;
  action: string;
  recipients: string[];
}

interface BounceRule {
  test: (text: string, subject: string) => boolean;
  kind: "bounce" | "delay";
  title: string;
  summary: string;
  action: string;
}

const BOUNCE_RULES: BounceRule[] = [
  {
    kind: "bounce",
    test: (text) =>
      text.includes("record not found for mx") ||
      text.includes("no mx record") ||
      text.includes("nxdomain") ||
      text.includes("name or service not known") ||
      text.includes("dns lookup failed"),
    title: "Couldn't find or reach the receiving mail server",
    summary:
      "Your email didn't go through because there was a temporary problem finding the other side's mail server.",
    action:
      "Wait 2–3 minutes and send it again. Also check the spelling after '@' in the email address. If it keeps failing, share this email with your IT team.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("connection timed out") ||
      text.includes("os error 110") ||
      text.includes("connection refused") ||
      text.includes("network is unreachable") ||
      text.includes("dial tcp"),
    title: "The other email server didn't respond",
    summary:
      "Their email system took too long to answer or wasn't reachable when your message was sent.",
    action:
      "Wait a few minutes and try sending again. If it happens with every email you send, please tell your IT team.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("5.1.1") ||
      text.includes("user unknown") ||
      text.includes("no such user") ||
      text.includes("does not exist") ||
      text.includes("unknown user") ||
      text.includes("recipient address rejected") ||
      text.includes("mailbox unavailable") ||
      text.includes("invalid recipient"),
    title: "This email address doesn't exist",
    summary:
      "The receiving company turned down your email because nobody there uses this exact address.",
    action:
      "Look closely for spelling mistakes (extra dots, wrong letters, or an old address), fix it, and send again.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("5.2.2") ||
      text.includes("quota exceeded") ||
      text.includes("mailbox full") ||
      text.includes("over quota") ||
      text.includes("insufficient system storage"),
    title: "The recipient's inbox is full",
    summary:
      "The person you emailed has run out of inbox space, so new emails can't fit in right now.",
    action:
      "Call or message them to clear some space in their inbox, then resend your email.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("5.3.4") ||
      text.includes("message too large") ||
      text.includes("size limit") ||
      text.includes("exceeds maximum") ||
      text.includes("too big"),
    title: "Your email or attachment is too big",
    summary:
      "The files attached to this email are larger than the other person's mailbox allows.",
    action:
      "Remove large files or compress them, or upload them somewhere and send a download link instead.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("dmarc") ||
      text.includes("spf") ||
      text.includes("dkim") ||
      text.includes("ptr") ||
      text.includes("blocked") ||
      text.includes("spam") ||
      text.includes("blacklist") ||
      text.includes("policy") ||
      text.includes("5.7."),
    title: "Blocked by the recipient's security filter",
    summary:
      "The receiving company's spam or security shield turned away this message.",
    action:
      "Forward this bounce message to your IT team so they can check your domain's sending permissions.",
  },
  {
    kind: "delay",
    test: (text, subject) =>
      subject.includes("delay in message delivery") ||
      text.includes("has been delayed") ||
      text.includes("4.2.") ||
      text.includes("4.5.") ||
      text.includes("421 ") ||
      text.includes("450 ") ||
      text.includes("451 ") ||
      text.includes("rate limit") ||
      text.includes("too many requests") ||
      text.includes("temporarily deferred"),
    title: "Delivery is delayed — no need to resend yet",
    summary:
      "The recipient's inbox is busy right now, so our server has paused briefly and will keep trying on its own.",
    action:
      "You don't need to send it again. You'll only receive another notice if delivery still fails later.",
  },
];

function extractBounceBodyText(email: Email): string {
  const parts: string[] = [];
  const primary = verificationCodeBodyText(email);
  if (primary) parts.push(primary);

  for (const part of email.textBody ?? []) {
    const val = part.partId ? email.bodyValues?.[part.partId]?.value : undefined;
    if (val && !parts.includes(val)) {
      parts.push(val);
    }
  }
  return parts.join("\n").slice(0, 12000);
}

function extractBounceRecipients(rawText: string, panelHost: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const matches = rawText.match(/<([a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})>/gi) ?? [];
  for (const raw of matches) {
    const clean = raw.slice(1, -1).trim();
    const lower = clean.toLowerCase();
    const dom = lower.split("@")[1] ?? "";
    if (dom === panelHost || seen.has(lower)) continue;
    seen.add(lower);
    out.push(clean);
    if (out.length >= 6) break;
  }
  return out;
}

export function explainServerBounce(email: Email | null | undefined, config?: Partial<ConfigData> | null): BounceExplanation | null {
  if (!email) return null;
  const senderEmail = email.from?.[0]?.email;
  if (!isServerHostnameEmail(senderEmail, config)) return null;

  const subject = (email.subject ?? "").trim().toLowerCase();
  const body = extractBounceBodyText(email);
  const textLower = body.toLowerCase();

  const looksLikeDsn =
    subject.includes("failed to deliver") ||
    subject.includes("delay in message delivery") ||
    subject.includes("partially delivered") ||
    subject.includes("undelivered mail") ||
    subject.includes("delivery status notification") ||
    textLower.includes("your message could not be delivered") ||
    textLower.includes("message delivery has been delayed");

  if (!looksLikeDsn) return null;

  const panelHost = resolvePanelHostname(config);
  const recipients = extractBounceRecipients(body, panelHost);

  for (const rule of BOUNCE_RULES) {
    if (rule.test(textLower, subject)) {
      return {
        kind: rule.kind,
        title: rule.title,
        summary: rule.summary,
        action: rule.action,
        recipients,
      };
    }
  }

  return {
    kind: subject.includes("delay") ? "delay" : "bounce",
    title: subject.includes("delay")
      ? "Delivery is delayed"
      : "Your email couldn't be delivered",
    summary:
      "Your email bounced back before reaching the person you sent it to.",
    action:
      "Double-check the recipient email address below. You can open the attached Email.eml copy to edit and resend it, or share it with your IT team.",
    recipients,
  };
}

function SparkleGlyph() {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" className="h-3 w-3 shrink-0" aria-hidden="true">
      <path d="M8 1.25c.26 0 .48.17.55.42l.9 3.25 3.25.9a.57.57 0 0 1 0 1.1l-3.25.9-.9 3.25a.57.57 0 0 1-1.1 0l-.9-3.25-3.25-.9a.57.57 0 0 1 0-1.1l3.25-.9.9-3.25A.57.57 0 0 1 8 1.25Zm4.5 8.5c.17 0 .32.11.37.27l.45 1.63 1.63.45a.38.38 0 0 1 0 .74l-1.63.45-.45 1.63a.38.38 0 0 1-.74 0l-.45-1.63-1.63-.45a.38.38 0 0 1 0-.74l1.63-.45.45-1.63a.38.38 0 0 1 .37-.27Z" />
    </svg>
  );
}

/**
 * Plain-English bounce summary rendered above Stalwart's raw bounce text
 * so non-technical users understand what happened and what to do next.
 */
export function ServerBounceNotice({
  email,
  className,
  style,
}: {
  email?: Email | null;
  className?: string;
  style?: React.CSSProperties;
}) {
  const config = useConfig();
  const info = useMemo(
    () => explainServerBounce(email, config),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [email?.id, email?.subject, email?.from, email?.bodyValues, config.panelHostname, config.jmapServerUrl],
  );

  if (!info) return null;

  const isDelay = info.kind === "delay";
  const Icon = isDelay ? Clock : AlertTriangle;

  return (
    <div className={className} style={style} data-server-bounce-notice="">
      <div
        className={cn(
          "rounded-lg border px-4 py-3 text-sm",
          isDelay
            ? "border-amber-500/35 bg-amber-500/10 text-foreground"
            : "border-red-500/35 bg-red-500/10 text-foreground",
        )}
      >
        <div className="flex items-start gap-3">
          <Icon
            className={cn(
              "mt-0.5 h-5 w-5 shrink-0",
              isDelay ? "text-amber-600 dark:text-amber-400" : "text-red-600 dark:text-red-400",
            )}
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold leading-snug">{info.title}</div>
              <a
                href="https://idevelop.pro"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 rounded-full border border-border/80 bg-background/70 px-2.5 py-0.5 text-[11px] font-medium text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
                title="Plain-English bounce helper by Rahul Manek (iDevelop Pro)"
              >
                <SparkleGlyph />
                <span>AI Summary by Rahul Manek</span>
              </a>
            </div>
            <p className="text-muted-foreground leading-relaxed">{info.summary}</p>
            {info.recipients.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span className="text-xs font-medium text-muted-foreground">
                  {isDelay ? "Waiting to deliver to:" : "Not delivered to:"}
                </span>
                {info.recipients.map((rcpt) => (
                  <span
                    key={rcpt}
                    className="rounded border border-border bg-background/80 px-2 py-0.5 font-mono text-xs text-foreground"
                  >
                    {rcpt}
                  </span>
                ))}
              </div>
            )}
            <p className="text-xs text-muted-foreground pt-0.5">
              <span className="font-medium text-foreground">What to do: </span>
              {info.action}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
