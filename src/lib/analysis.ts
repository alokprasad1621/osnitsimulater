import { md5 } from "./md5";
import type { MxRecord } from "./dns";

/* ------------------------------------------------------------------ types */

export interface EmailParts {
  address: string;
  local: string;
  domain: string;
}

export type LookupStatus = "ok" | "error";

export interface DnsSnapshot {
  mx: { status: LookupStatus; records: MxRecord[] };
  a: { status: LookupStatus; records: string[] };
  ns: { status: LookupStatus; records: string[] };
  txt: { status: LookupStatus; records: string[] };
  dmarc: { status: LookupStatus; raw: string | null };
}

export interface GravatarResult {
  status: LookupStatus;
  exists: boolean;
  hash: string;
  url: string;
}

export type Severity = "good" | "info" | "warn" | "bad";

export interface Finding {
  severity: Severity;
  title: string;
  detail: string;
}

export type Grade = "HARDENED" | "MODERATE" | "EXPOSED" | "CRITICAL";
export type MailClass = "corporate" | "free" | "disposable" | "unknown";

export interface SpfAnalysis {
  found: boolean;
  raw: string | null;
  allMechanism: "hardfail" | "softfail" | "fail-open" | "missing";
  includes: string[];
}

export interface DmarcAnalysis {
  found: boolean;
  raw: string | null;
  policy: "none" | "quarantine" | "reject" | null;
  reporting: boolean;
  pct: number | null;
}

export interface IntelReport {
  score: number;
  grade: Grade;
  findings: Finding[];
  vendor: string | null;
  mailClass: MailClass;
  isRoleAccount: boolean;
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
  aliases: string[];
}

/* -------------------------------------------------------------- constants */

const EMAIL_RE =
  /^[a-z0-9!#$%&'*+/=?^_`{|}~.-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

export function parseEmail(raw: string): EmailParts | null {
  const s = raw.trim().toLowerCase();
  if (!EMAIL_RE.test(s)) return null;
  const at = s.lastIndexOf("@");
  const local = s.slice(0, at);
  const domain = s.slice(at + 1);
  if (local.startsWith(".") || local.endsWith(".") || local.includes("..")) return null;
  return { address: `${local}@${domain}`, local, domain };
}

const FREE_DOMAIN_VENDOR: Record<string, string> = {
  "gmail.com": "Google",
  "googlemail.com": "Google",
  "yahoo.com": "Yahoo",
  "ymail.com": "Yahoo",
  "outlook.com": "Microsoft",
  "hotmail.com": "Microsoft",
  "live.com": "Microsoft",
  "msn.com": "Microsoft",
  "icloud.com": "Apple",
  "me.com": "Apple",
  "mac.com": "Apple",
  "proton.me": "Proton",
  "protonmail.com": "Proton",
  "tuta.io": "Tuta",
  "tutanota.com": "Tuta",
  "zoho.com": "Zoho",
  "aol.com": "Yahoo (AOL)",
  "gmx.com": "GMX",
  "gmx.de": "GMX",
  "web.de": "Web.de",
  "mail.com": "Mail.com",
  "yandex.com": "Yandex",
  "yandex.ru": "Yandex",
  "qq.com": "Tencent",
  "163.com": "NetEase",
  "126.com": "NetEase",
  "fastmail.com": "Fastmail",
  "rediffmail.com": "Rediff",
};

const DISPOSABLE_DOMAINS = new Set([
  "mailinator.com",
  "yopmail.com",
  "guerrillamail.com",
  "guerrillamail.net",
  "10minutemail.com",
  "tempmail.com",
  "temp-mail.org",
  "trashmail.com",
  "sharklasers.com",
  "getnada.com",
  "maildrop.cc",
  "dispostable.com",
  "fakeinbox.com",
  "throwawaymail.com",
  "mintemail.com",
  "mailnesia.com",
  "burnermail.io",
  "tempail.com",
  "emailondeck.com",
  "mohmal.com",
  "spamgourmet.com",
]);

const ROLE_ACCOUNTS = new Set([
  "admin", "administrator", "info", "support", "sales", "hello", "contact",
  "abuse", "postmaster", "security", "billing", "hr", "jobs", "careers",
  "press", "media", "office", "team", "help", "noc", "legal", "privacy",
  "marketing", "root", "hostmaster", "webmaster", "it", "ops", "dev",
]);

const MX_SIGNATURES: Array<{ pattern: RegExp; vendor: string }> = [
  { pattern: /googlemail\.com|aspmx\d?\.l\.google\.com|google\.com$/i, vendor: "Google Workspace" },
  { pattern: /protection\.outlook\.com/i, vendor: "Microsoft 365 (EOP)" },
  { pattern: /outlook\.com/i, vendor: "Microsoft 365" },
  { pattern: /pphosted\.com/i, vendor: "Proofpoint gateway" },
  { pattern: /messagelabs\.com/i, vendor: "Broadcom Email Security" },
  { pattern: /mimecast\.com/i, vendor: "Mimecast gateway" },
  { pattern: /barracuda/i, vendor: "Barracuda gateway" },
  { pattern: /protonmail\.ch|proton\.ch/i, vendor: "Proton Mail" },
  { pattern: /zoho/i, vendor: "Zoho Mail" },
  { pattern: /amazonses\.com/i, vendor: "Amazon SES" },
  { pattern: /fastmail/i, vendor: "Fastmail" },
  { pattern: /yandex/i, vendor: "Yandex" },
  { pattern: /mail\.ru/i, vendor: "Mail.ru" },
  { pattern: /ovh\.net|ovh\.com/i, vendor: "OVHcloud" },
  { pattern: /gandi\.net/i, vendor: "Gandi" },
  { pattern: /ionos|1and1|schlund/i, vendor: "IONOS" },
  { pattern: /dreamhost/i, vendor: "DreamHost" },
  { pattern: /mailgun\.org/i, vendor: "Mailgun" },
  { pattern: /sendgrid\.net/i, vendor: "SendGrid" },
];

/* -------------------------------------------------------------- analysis */

function analyzeSpf(txtRecords: string[]): SpfAnalysis {
  const raw = txtRecords.find((t) => t.toLowerCase().startsWith("v=spf1")) ?? null;
  if (!raw) return { found: false, raw: null, allMechanism: "missing", includes: [] };

  const tokens = raw.split(/\s+/);
  let allMechanism: SpfAnalysis["allMechanism"] = "missing";
  for (const tok of tokens) {
    const t = tok.toLowerCase();
    if (t === "-all") allMechanism = "hardfail";
    else if (t === "~all") allMechanism = allMechanism === "hardfail" ? "hardfail" : "softfail";
    else if (t === "all" || t === "+all") {
      if (allMechanism !== "hardfail" && allMechanism !== "softfail") allMechanism = "fail-open";
    }
  }
  const includes = tokens
    .filter((t) => t.toLowerCase().startsWith("include:"))
    .map((t) => t.slice(8));
  return { found: true, raw, allMechanism, includes };
}

function analyzeDmarc(raw: string | null): DmarcAnalysis {
  if (!raw) return { found: false, raw: null, policy: null, reporting: false, pct: null };
  const lower = raw.toLowerCase();
  const policyMatch = lower.match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)/);
  const pctMatch = lower.match(/(?:^|;)\s*pct\s*=\s*(\d+)/);
  return {
    found: true,
    raw,
    policy: (policyMatch?.[1] as DmarcAnalysis["policy"]) ?? null,
    reporting: /rua\s*=/.test(lower),
    pct: pctMatch ? Math.min(100, parseInt(pctMatch[1], 10)) : null,
  };
}

function fingerprintVendor(dns: DnsSnapshot, domain: string): string | null {
  if (dns.mx.status === "ok") {
    const joined = dns.mx.records.map((r) => r.host).join(" ");
    for (const sig of MX_SIGNATURES) {
      if (sig.pattern.test(joined)) return sig.vendor;
    }
  }
  return FREE_DOMAIN_VENDOR[domain] ?? null;
}

export function buildAliases(local: string): string[] {
  const base = local.split("+")[0];
  const parts = base.split(/[._\-]+/).filter(Boolean);
  const first = parts[0] ?? base;
  const last = parts.length > 1 ? parts[parts.length - 1] : "";
  const out = new Set<string>();

  const add = (s?: string) => {
    if (!s) return;
    const v = s.toLowerCase();
    if (v.length >= 2 && v.length <= 32 && /^[a-z0-9._-]+$/.test(v)) out.add(v);
  };

  add(base);
  add(first);
  add(last);
  if (last) {
    add(`${first}.${last}`);
    add(`${first}${last}`);
    add(`${first}_${last}`);
    add(`${first}-${last}`);
    add(`${first[0]}${last}`);
    add(`${first[0]}.${last}`);
    add(`${first}.${last[0]}`);
    add(`${last}${first[0]}`);
    add(`${last}.${first}`);
  }
  if (base.includes("+")) add(base);
  return [...out].slice(0, 12);
}

export interface PlatformLink {
  name: string;
  note: string;
  build: (handle: string) => string;
}

export const HANDLE_PLATFORMS: PlatformLink[] = [
  { name: "GitHub", note: "user search", build: (h) => `https://github.com/search?q=${encodeURIComponent(h)}&type=users` },
  { name: "X / Twitter", note: "user search", build: (h) => `https://x.com/search?q=${encodeURIComponent(`"${h}"`)}&f=user` },
  { name: "Reddit", note: "global search", build: (h) => `https://www.reddit.com/search/?q=${encodeURIComponent(h)}` },
  { name: "Keybase", note: "identity proof", build: (h) => `https://keybase.io/${encodeURIComponent(h)}` },
  { name: "Hacker News", note: "profile + posts", build: (h) => `https://hn.algolia.com/?dateRange=all&prefix=true&query=${encodeURIComponent(h)}&sort=byPopularity&type=story` },
  { name: "GitLab", note: "direct profile", build: (h) => `https://gitlab.com/${encodeURIComponent(h)}` },
  { name: "Instagram", note: "via Google index", build: (h) => `https://www.google.com/search?q=${encodeURIComponent(`site:instagram.com "${h}"`)}` },
];

export function gravatarFor(address: string): { hash: string; url: string } {
  const hash = md5(address.trim().toLowerCase());
  return { hash, url: `https://www.gravatar.com/avatar/${hash}?s=160&d=404` };
}

export function analyzeIntel(parts: EmailParts, dns: DnsSnapshot, gravatar: GravatarResult): IntelReport {
  const findings: Finding[] = [];
  let score = 100;
  const add = (severity: Severity, title: string, detail: string) =>
    findings.push({ severity, title, detail });

  const vendor = fingerprintVendor(dns, parts.domain);
  const mailClass: MailClass = DISPOSABLE_DOMAINS.has(parts.domain)
    ? "disposable"
    : FREE_DOMAIN_VENDOR[parts.domain]
      ? "free"
      : vendor
        ? "corporate"
        : dns.mx.status === "ok" && dns.mx.records.length > 0
          ? "corporate"
          : "unknown";

  const localBase = parts.local.split("+")[0];
  const isRoleAccount = ROLE_ACCOUNTS.has(localBase) || ROLE_ACCOUNTS.has(parts.local);

  /* ----- transport & auth posture ----- */
  const spf = analyzeSpf(dns.txt.status === "ok" ? dns.txt.records : []);
  const dmarc = analyzeDmarc(dns.dmarc.status === "ok" ? dns.dmarc.raw : null);

  if (dns.mx.status === "ok") {
    if (dns.mx.records.length === 0) {
      score -= 12;
      add(
        "warn",
        "No MX records published",
        dns.a.status === "ok" && dns.a.records.length > 0
          ? "RFC 5321 falls back to the A record — the domain probably does not accept mail at scale."
          : "Without MX or A records the domain cannot receive mail. The address may be purely synthetic.",
      );
    } else if (vendor) {
      add("good", `Mail infrastructure attributed: ${vendor}`, "MX telemetry matched a known provider fingerprint, giving you an anchor for further infrastructure pivots.");
    } else {
      add("info", "Self-hosted or niche mail stack", "MX hosts matched no known vendor fingerprint — worth a manual WHOIS/ASN pivot.");
    }
  } else {
    score -= 8;
    add("bad", "MX lookup failed", "Resolver unreachable or query blocked. Re-run the check for complete telemetry.");
  }

  if (dns.txt.status === "ok") {
    if (!spf.found) {
      score -= 25;
      add("bad", "No SPF record", "Anyone can spoof mail from this domain — phishing from it is trivial. Strong indicator the domain owner does not operate mature mail security.");
    } else if (spf.allMechanism === "fail-open") {
      score -= 30;
      add("bad", "SPF fails open (+all)", "The policy explicitly authorizes every sender on the internet. Spoofing protection is effectively disabled.");
    } else if (spf.allMechanism === "missing") {
      score -= 18;
      add("warn", "SPF has no `all` terminator", "Without an `all` mechanism the policy is non-terminating; receivers often treat it as neutral.");
    } else if (spf.allMechanism === "softfail") {
      score -= 8;
      add("warn", `SPF softfail (~all) with ${spf.includes.length} include(s)`, "Unauthorized senders are marked but usually still delivered. Each `include:` also widens the spoofing surface.");
    } else {
      add("good", `SPF hardfail (-all), ${spf.includes.length} include(s)`, "Unauthorized senders are rejected. The domain actively resists spoofing.");
    }
  }

  if (dns.dmarc.status === "ok") {
    if (!dmarc.found) {
      score -= 18;
      add("warn", "No DMARC record at _dmarc." + parts.domain, "SPF/DKIM alignment is never enforced, so domain-spoofed mail reaches inboxes unchallenged.");
    } else if (dmarc.policy === "reject") {
      add("good", "DMARC policy: reject" + (dmarc.pct !== null && dmarc.pct < 100 ? ` (pct=${dmarc.pct})` : ""), "Forged mail claiming this domain is rejected at the receiver. Best-in-class posture.");
    } else if (dmarc.policy === "quarantine") {
      score -= 4;
      add("good", "DMARC policy: quarantine", "Suspicious mail is diverted to spam rather than rejected — solid, not maximal.");
    } else {
      score -= 12;
      add("warn", "DMARC in monitoring mode (p=none)", dmarc.reporting ? "The domain collects abuse reports but takes no enforcement action yet." : "No enforcement and no reporting street address — purely observational.");
    }
  }

  /* ----- target classification ----- */
  if (mailClass === "disposable") {
    score -= 35;
    add("bad", "Disposable burn domain", "This is a throwaway mail service. Identity signal is near zero and the mailbox may already be dead.");
  } else if (mailClass === "free") {
    score -= 10;
    add("info", `Free consumer provider${vendor ? ` (${vendor})` : ""}`, "Shared public infrastructure — no organizational attribution. Pivot on the handle itself, not the domain.");
  }

  if (isRoleAccount) {
    add("info", "Role mailbox detected", `“${localBase}@” is a functional alias (team or service), not a personal identity. Expect group ownership and rotation.`);
  }

  if (parts.local.includes("+")) {
    add("info", "Plus-addressing in use", "The `+tag` suffix routes to the base mailbox — strip it to find the canonical identity.");
  }

  /* ----- avatar exposure ----- */
  if (gravatar.status === "ok") {
    if (gravatar.exists) {
      score -= 4;
      add("warn", "Avatar exposure on Gravatar", "The MD5 of this address resolves to a public profile image — a direct visual identity link, and a pivot into the Gravatar profile.");
    } else {
      add("info", "No Gravatar exposure", "The address hash does not resolve to a public avatar.");
    }
  }

  /* ----- infrastructure context ----- */
  if (dns.ns.status === "ok" && dns.ns.records.length > 0) {
    add("info", `Nameservers: ${dns.ns.records.slice(0, 3).join(", ")}${dns.ns.records.length > 3 ? "…" : ""}`, "NS delegation reveals the DNS operator — useful for ASN and registrar pivots.");
  }

  score = Math.max(0, Math.min(100, score));
  const grade: Grade =
    score >= 85 ? "HARDENED" : score >= 65 ? "MODERATE" : score >= 40 ? "EXPOSED" : "CRITICAL";

  const aliases = buildAliases(parts.local);

  const order: Record<Severity, number> = { bad: 0, warn: 1, info: 2, good: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return { score, grade, findings, vendor, mailClass, isRoleAccount, spf, dmarc, aliases };
}
