"use client";

import React, { useMemo } from "react";
import { BadgeCheck, AlertTriangle, Clock } from "@/components/icons";
import { useConfig, type ConfigData } from "@/hooks/use-config";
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
 * Returns the local same-origin URL for the panel's uploaded brand favicon SVG.
 */
export function resolveServerBrandLogoUrl(config?: Partial<ConfigData> | null): string {
  const raw = (config?.faviconUrl ?? "").trim();
  return withBasePath(raw || "/branding/favicon.svg");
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
    title: "Delivery server could not be found (DNS / MX lookup failed)",
    summary:
      "The mail server could not look up the destination mail server address in DNS right now, so this message bounced.",
    action:
      "Wait a few minutes and resend, or check that the recipient domain spelling (@domain) is correct. If this mentions your relay host, ask your mail administrator to verify outbound relay DNS.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("connection timed out") ||
      text.includes("os error 110") ||
      text.includes("connection refused") ||
      text.includes("network is unreachable") ||
      text.includes("dial tcp"),
    title: "Recipient mail server did not respond (Connection timeout)",
    summary:
      "The destination server could not be reached over the network before the connection timed out.",
    action:
      "Try sending again shortly. If this happens for every email, ask your mail administrator to verify outbound SMTP / relay settings.",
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
    title: "Recipient email address does not exist",
    summary:
      "The destination mail server rejected this email because no mailbox exists for that address.",
    action:
      "Double-check the recipient address spelling for typos and send again.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("5.2.2") ||
      text.includes("quota exceeded") ||
      text.includes("mailbox full") ||
      text.includes("over quota") ||
      text.includes("insufficient system storage"),
    title: "Recipient mailbox is full",
    summary:
      "The person you emailed has run out of inbox storage space, so their server cannot accept new messages.",
    action:
      "Contact the recipient through another channel so they can free up mailbox space, then resend.",
  },
  {
    kind: "bounce",
    test: (text) =>
      text.includes("5.3.4") ||
      text.includes("message too large") ||
      text.includes("size limit") ||
      text.includes("exceeds maximum") ||
      text.includes("too big"),
    title: "Email or attachment is too large",
    summary:
      "The total size of this email and its attachments exceeds what the recipient's mail server accepts.",
    action:
      "Remove large attachments or share them via a download link instead, then resend.",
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
    title: "Blocked by recipient security or spam policy",
    summary:
      "The destination mail server refused this email because of sender verification (SPF/DKIM/DMARC) or anti-spam policy checks.",
    action:
      "Ask your mail administrator to inspect your domain DNS records (SPF, DKIM, DMARC) and outbound relay status in the panel.",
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
    title: "Temporary delivery delay (Server will retry automatically)",
    summary:
      "The recipient's mail server is busy or temporarily rate-limiting connections.",
    action:
      "You do not need to resend right now — our server is keeping the email in queue and retrying automatically.",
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
      ? "Email delivery is delayed"
      : "Bounce Notice — Your email could not be delivered",
    summary:
      "The mail server returned this email because delivery to one or more recipients did not succeed.",
    action:
      "Check the recipient address(es) and technical details below. The original message is attached as Email.eml if you want to edit and resend it.",
    recipients,
  };
}

/**
 * Clean, readable bounce explanation banner rendered above Stalwart's raw DSN
 * text inside the email reader so non-technical users understand bounces immediately.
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
            <div className="font-semibold leading-snug">{info.title}</div>
            <p className="text-muted-foreground leading-relaxed">{info.summary}</p>
            {info.recipients.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                <span className="text-xs font-medium text-muted-foreground">Affected recipient(s):</span>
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
