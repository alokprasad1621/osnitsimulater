import { useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  Fingerprint,
  Globe,
  KeyRound,
  MailWarning,
  RotateCw,
  Server,
  ShieldCheck,
  Users,
} from "lucide-react";
import {
  HANDLE_PLATFORMS,
  type DnsSnapshot,
  type EmailParts,
  type GravatarResult,
  type Grade,
  type IntelReport,
  type Severity,
} from "../lib/analysis";
import { copyText } from "../lib/report";
import { CopyButton, ExtLink, Panel, SEVERITY_META, SeverityChip, Tag, cn } from "./ui";
import type { CheckId } from "./ScanProgress";

/* -------------------------------------------------------------- verdict */

const GRADE_COLOR: Record<Grade, { hex: string; text: string }> = {
  HARDENED: { hex: "#40e2c6", text: "text-signal-400" },
  MODERATE: { hex: "#5fb1ff", text: "text-radar-400" },
  EXPOSED: { hex: "#ffb454", text: "text-ember-400" },
  CRITICAL: { hex: "#ff6f61", text: "text-flare-400" },
};

export function VerdictPanel({ report }: { report: IntelReport }) {
  const R = 54;
  const C = 2 * Math.PI * R;
  const g = GRADE_COLOR[report.grade];
  const counts = useMemo(() => {
    const c: Record<Severity, number> = { good: 0, info: 0, warn: 0, bad: 0 };
    for (const f of report.findings) c[f.severity]++;
    return c;
  }, [report]);

  return (
    <Panel
      title="THREAT POSTURE"
      code="MOD-A"
      icon={<ShieldCheck className="h-4 w-4" />}
      accent="text-radar-400"
    >
      <div className="flex items-center gap-5">
        <div className="relative h-[128px] w-[128px] shrink-0">
          <svg viewBox="0 0 128 128" className="h-full w-full -rotate-90">
            <circle cx="64" cy="64" r={R} fill="none" stroke="#122133" strokeWidth="8" />
            <motion.circle
              cx="64"
              cy="64"
              r={R}
              fill="none"
              stroke={g.hex}
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={C}
              initial={{ strokeDashoffset: C }}
              animate={{ strokeDashoffset: C * (1 - report.score / 100) }}
              transition={{ duration: 1.1, ease: "easeOut", delay: 0.15 }}
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <motion.span
              className={cn("font-display text-3xl font-bold", g.text)}
              initial={{ opacity: 0, scale: 0.8 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ delay: 0.4, duration: 0.35 }}
            >
              {report.score}
            </motion.span>
            <span className="font-mono text-[9px] tracking-[0.2em] text-mist-600">/100</span>
          </div>
        </div>

        <div className="min-w-0">
          <p className={cn("font-display text-xl font-bold tracking-[0.18em]", g.text)}>
            {report.grade}
          </p>
          <p className="font-mono mt-1 text-[11px] leading-relaxed text-mist-500">
            {report.grade === "HARDENED" && "Domain resists spoofing; strong auth posture."}
            {report.grade === "MODERATE" && "Partial enforcement — exploitable gaps remain."}
            {report.grade === "EXPOSED" && "Weak mail auth; spoofing is realistic."}
            {report.grade === "CRITICAL" && "Fail-open or absent controls; trivial abuse."}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2.5">
            {(["bad", "warn", "info", "good"] as Severity[]).map((s) => (
              <span key={s} className="font-mono flex items-center gap-1.5 text-[10.5px] text-mist-500">
                <span className={cn("h-1.5 w-1.5 rounded-full", SEVERITY_META[s].dot)} />
                {counts[s]}
              </span>
            ))}
          </div>
        </div>
      </div>

      <ul className="mt-4 max-h-[300px] space-y-2 overflow-y-auto pr-1">
        {report.findings.map((f, i) => (
          <motion.li
            key={f.title}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.25 + i * 0.06, duration: 0.3 }}
            className="border border-edge-soft bg-abyss-900/60 p-2.5"
          >
            <div className="flex items-start justify-between gap-2">
              <span className="font-display text-[12px] font-semibold tracking-wide text-mist-100">
                {f.title}
              </span>
              <SeverityChip severity={f.severity} />
            </div>
            <p className="mt-1 text-[12px] leading-relaxed text-mist-500">{f.detail}</p>
          </motion.li>
        ))}
      </ul>
    </Panel>
  );
}

/* ------------------------------------------------------------- identity */

export function IdentityPanel({
  parts,
  report,
  gravatar,
}: {
  parts: EmailParts;
  report: IntelReport;
  gravatar: GravatarResult;
}) {
  const [imgFailed, setImgFailed] = useState(false);
  const showImg = gravatar.status === "ok" && gravatar.exists && !imgFailed;
  const classTone = { corporate: "teal", free: "sky", disposable: "red", unknown: "dim" } as const;

  return (
    <Panel title="IDENTITY DOSSIER" code="MOD-B" icon={<Fingerprint className="h-4 w-4" />}>
      <div className="flex items-center gap-4">
        <div className="relative h-[72px] w-[72px] shrink-0 overflow-hidden border border-edge bg-abyss-950">
          {showImg ? (
            <img
              src={gravatar.url}
              alt="Gravatar profile"
              className="h-full w-full object-cover"
              onError={() => setImgFailed(true)}
            />
          ) : (
            <div className="font-display flex h-full w-full items-center justify-center text-2xl font-bold text-mist-600">
              {parts.local.slice(0, 2).toUpperCase()}
            </div>
          )}
          {gravatar.status === "ok" && gravatar.exists && !imgFailed && (
            <span className="absolute bottom-0 left-0 h-1 w-full bg-signal-500" />
          )}
        </div>
        <div className="min-w-0">
          <p className="font-mono truncate text-[15px] text-mist-100">
            {parts.local}
            <span className="text-ember-400">@</span>
            <span className="text-signal-300">{parts.domain}</span>
          </p>
          <p className="font-mono mt-1.5 flex flex-wrap gap-1.5">
            <Tag tone={classTone[report.mailClass]}>{report.mailClass.toUpperCase()} MAIL</Tag>
            {report.vendor && <Tag tone="sky">{report.vendor}</Tag>}
            {report.isRoleAccount && <Tag tone="amber">ROLE MAILBOX</Tag>}
          </p>
        </div>
      </div>

      <div className="font-mono mt-4 space-y-1.5 border border-edge-soft bg-abyss-950/60 p-3 text-[11px] text-mist-500">
        <p className="flex justify-between gap-3">
          <span className="text-mist-600">GRV-HASH</span>
          <span className="truncate text-mist-300">
            {gravatar.status === "ok" ? gravatar.hash.slice(0, 18) + "…" : "lookup failed"}
          </span>
        </p>
        <p className="flex justify-between gap-3">
          <span className="text-mist-600">AVATAR</span>
          <span className={gravatar.status === "ok" && gravatar.exists ? "text-ember-300" : ""}>
            {gravatar.status !== "ok"
              ? "UNKNOWN"
              : gravatar.exists
                ? "EXPOSED"
                : "NONE"}
          </span>
        </p>
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        <ExtLink href={`https://www.whois.com/whois/${parts.domain}`}>WHOIS</ExtLink>
        <ExtLink href={`https://crt.sh/?q=%25.${parts.domain}`}>crt.sh certs</ExtLink>
        <ExtLink href={`https://urlscan.io/search/#domain%3A%22${parts.domain}%22`}>urlscan</ExtLink>
        <ExtLink href={`https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${parts.domain}&run=toolpage`}>
          MXToolbox
        </ExtLink>
        <ExtLink href={`mailto:abuse@${parts.domain}`}>abuse@{parts.domain}</ExtLink>
      </div>
    </Panel>
  );
}

/* ------------------------------------------------------------------ dns */

function RetryNote({ onRetry, retrying }: { onRetry: () => void; retrying: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 border border-flare-500/30 bg-flare-500/5 px-3 py-2.5">
      <span className="font-mono text-[11px] text-flare-300">LOOKUP FAILED — resolver unreachable</span>
      <button
        type="button"
        onClick={onRetry}
        disabled={retrying}
        className="font-mono flex items-center gap-1.5 border border-flare-500/40 px-2 py-1 text-[10.5px] tracking-wider text-flare-300 transition-colors hover:bg-flare-500/10 disabled:opacity-50"
      >
        <RotateCw className={cn("h-3 w-3", retrying && "animate-spin")} />
        RETRY
      </button>
    </div>
  );
}

export function DnsPanel({
  dns,
  report,
  onRetry,
  retrying,
}: {
  dns: DnsSnapshot;
  report: IntelReport;
  onRetry: (id: CheckId) => void;
  retrying: CheckId | null;
}) {
  return (
    <Panel title="DNS TELEMETRY" code="MOD-C" icon={<Server className="h-4 w-4" />} accent="text-ember-400">
      <div className="space-y-4">
        {/* MX */}
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="font-mono text-[10.5px] tracking-[0.2em] text-mist-600">MX · MAIL ROUTING</span>
            {dns.mx.status === "ok" && (
              <span className="font-mono text-[10px] text-mist-600">{dns.mx.records.length} RECORD(S)</span>
            )}
          </div>
          {dns.mx.status === "error" ? (
            <RetryNote onRetry={() => onRetry("mx")} retrying={retrying === "mx"} />
          ) : dns.mx.records.length === 0 ? (
            <p className="font-mono border border-edge-soft bg-abyss-950/60 px-3 py-2 text-[11px] text-ember-300">
              No MX published — RFC 5321 A-record fallback applies.
            </p>
          ) : (
            <ul className="space-y-1">
              {dns.mx.records.slice(0, 6).map((r) => (
                <li
                  key={r.host + r.priority}
                  className="flex items-center gap-3 border border-edge-soft bg-abyss-950/60 px-3 py-1.5 transition-colors hover:border-edge"
                >
                  <span className="font-mono w-9 shrink-0 border border-edge px-1 py-0.5 text-center text-[10px] text-ember-300">
                    {r.priority}
                  </span>
                  <span className="font-mono truncate text-[12px] text-mist-300">{r.host}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* SPF */}
        <div>
          <div className="mb-1.5 flex items-center gap-2">
            <span className="font-mono text-[10.5px] tracking-[0.2em] text-mist-600">TXT · SPF POLICY</span>
            {report.spf.found && (
              <Tag tone={report.spf.allMechanism === "hardfail" ? "teal" : report.spf.allMechanism === "softfail" ? "amber" : "red"}>
                {report.spf.allMechanism.replace("-", " ").toUpperCase()}
              </Tag>
            )}
            {report.spf.found && <Tag>{report.spf.includes.length} INCLUDES</Tag>}
          </div>
          {dns.txt.status === "error" ? (
            <RetryNote onRetry={() => onRetry("txt")} retrying={retrying === "txt"} />
          ) : report.spf.raw ? (
            <code className="font-mono block break-all border border-edge-soft bg-abyss-950/60 px-3 py-2 text-[11px] leading-relaxed text-signal-300">
              {report.spf.raw}
            </code>
          ) : (
            <p className="font-mono border border-flare-500/30 bg-flare-500/5 px-3 py-2 text-[11px] text-flare-300">
              No SPF record published — domain is spoofable.
            </p>
          )}
        </div>

        {/* DMARC */}
        <div>
          <div className="mb-1.5 flex items-center gap-2">
            <span className="font-mono text-[10.5px] tracking-[0.2em] text-mist-600">DMARC · _dmarc.&lt;domain&gt;</span>
            {report.dmarc.found && report.dmarc.policy && (
              <Tag tone={report.dmarc.policy === "reject" ? "teal" : report.dmarc.policy === "quarantine" ? "sky" : "amber"}>
                P={report.dmarc.policy.toUpperCase()}
              </Tag>
            )}
            {report.dmarc.found && report.dmarc.reporting && <Tag tone="sky">RUA REPORTING</Tag>}
          </div>
          {dns.dmarc.status === "error" ? (
            <RetryNote onRetry={() => onRetry("dmarc")} retrying={retrying === "dmarc"} />
          ) : report.dmarc.raw ? (
            <code className="font-mono block break-all border border-edge-soft bg-abyss-950/60 px-3 py-2 text-[11px] leading-relaxed text-radar-300">
              {report.dmarc.raw}
            </code>
          ) : (
            <p className="font-mono border border-ember-500/30 bg-ember-500/5 px-3 py-2 text-[11px] text-ember-300">
              No DMARC record — alignment never enforced.
            </p>
          )}
        </div>

        {/* NS + A */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <span className="font-mono mb-1.5 block text-[10.5px] tracking-[0.2em] text-mist-600">NS · DELEGATION</span>
            {dns.ns.status === "error" ? (
              <RetryNote onRetry={() => onRetry("ns")} retrying={retrying === "ns"} />
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {dns.ns.records.length === 0 && (
                  <span className="font-mono text-[11px] text-mist-600">none</span>
                )}
                {dns.ns.records.map((n) => (
                  <span key={n} className="font-mono border border-edge-soft bg-abyss-950/60 px-2 py-1 text-[11px] text-mist-300">
                    {n}
                  </span>
                ))}
              </div>
            )}
          </div>
          <div>
            <span className="font-mono mb-1.5 block text-[10.5px] tracking-[0.2em] text-mist-600">A · WEB FOOTPRINT</span>
            {dns.a.status === "error" ? (
              <RetryNote onRetry={() => onRetry("web")} retrying={retrying === "web"} />
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {dns.a.records.length === 0 && (
                  <span className="font-mono text-[11px] text-mist-600">none</span>
                )}
                {dns.a.records.map((a) => (
                  <span key={a} className="font-mono border border-edge-soft bg-abyss-950/60 px-2 py-1 text-[11px] text-mist-300">
                    {a}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </Panel>
  );
}

/* ----------------------------------------------------------- enumeration */

export function EnumPanel({
  parts,
  report,
  onToast,
}: {
  parts: EmailParts;
  report: IntelReport;
  onToast: (msg: string, kind?: "ok" | "err") => void;
}) {
  const [selected, setSelected] = useState(report.aliases[0] ?? parts.local);

  return (
    <Panel title="ENUMERATION & PIVOTS" code="MOD-D" icon={<Users className="h-4 w-4" />} accent="text-radar-400">
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-[10.5px] tracking-[0.2em] text-mist-600">
              ALIAS CANDIDATES · {report.aliases.length}
            </span>
            <CopyButton text={report.aliases.map((a) => `${a}@${parts.domain}`).join("\n")} onToast={onToast} label="copy all" />
          </div>
          <div className="flex flex-wrap gap-1.5">
            {report.aliases.map((a) => (
              <button
                key={a}
                type="button"
                onClick={() => setSelected(a)}
                className={cn(
                  "font-mono border px-2 py-1 text-[11px] transition-all",
                  selected === a
                    ? "border-radar-500/70 bg-radar-500/15 text-radar-300"
                    : "border-edge bg-abyss-950/60 text-mist-500 hover:border-mist-600 hover:text-mist-300",
                )}
              >
                {a}
              </button>
            ))}
          </div>

          <div className="mt-4">
            <span className="font-mono mb-1.5 block text-[10.5px] tracking-[0.2em] text-mist-600">
              HANDLE PIVOTS · {selected}
            </span>
            <ul className="space-y-1">
              {HANDLE_PLATFORMS.map((p) => (
                <li key={p.name}>
                  <a
                    href={p.build(selected)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="group flex items-center justify-between gap-2 border border-edge-soft bg-abyss-950/60 px-3 py-1.5 transition-colors hover:border-radar-500/50"
                  >
                    <span className="font-mono text-[12px] text-mist-300 group-hover:text-radar-300">{p.name}</span>
                    <span className="font-mono text-[10px] tracking-wider text-mist-600 group-hover:text-radar-400/80">
                      {p.note} ↗
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-[10.5px] tracking-[0.2em] text-mist-600">
              PATTERN SPRAY · @{parts.domain}
            </span>
          </div>
          <ul className="max-h-[190px] space-y-1 overflow-y-auto pr-1">
            {report.aliases.map((a) => {
              const addr = `${a}@${parts.domain}`;
              return (
                <li key={addr} className="group flex items-center gap-2">
                  <code className="font-mono min-w-0 flex-1 truncate border border-edge-soft bg-abyss-950/60 px-2.5 py-1.5 text-[11.5px] text-mist-300">
                    {addr}
                  </code>
                  <button
                    type="button"
                    onClick={async () => {
                      const ok = await copyText(addr);
                      onToast(ok ? `Copied ${addr}` : "Clipboard unavailable", ok ? "ok" : "err");
                    }}
                    className="font-mono border border-edge px-2 py-1.5 text-[10px] tracking-wider text-mist-500 opacity-0 transition-all hover:border-signal-600/60 hover:text-signal-300 group-hover:opacity-100"
                  >
                    COPY
                  </button>
                </li>
              );
            })}
          </ul>

          <div className="mt-4 border border-edge-soft bg-abyss-900/60 p-3">
            <p className="font-mono mb-2 flex items-center gap-2 text-[10.5px] tracking-[0.2em] text-mist-600">
              <MailWarning className="h-3.5 w-3.5 text-ember-400" />
              BREACH INTELLIGENCE · MANUAL HAND-OFF
            </p>
            <p className="mb-2.5 text-[11.5px] leading-relaxed text-mist-500">
              Breach APIs require keys, so OSNIT hands off instead of guessing — run the address
              through these directly:
            </p>
            <div className="flex flex-wrap gap-2">
              <ExtLink href="https://haveibeenpwned.com/">Have I Been Pwned</ExtLink>
              <ExtLink href="https://monitor.firefox.com/">Firefox Monitor</ExtLink>
              <ExtLink href={`https://dehashed.com/search?query=${encodeURIComponent(parts.address)}`}>
                DeHashed
              </ExtLink>
            </div>
          </div>

          <div className="mt-3 flex items-start gap-2.5 border border-edge-soft bg-abyss-900/60 p-3">
            <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0 text-radar-400" />
            <p className="text-[11.5px] leading-relaxed text-mist-500">
              Selected alias drives the pivot links. Cross-reference where the same handle appears
              on 3+ platforms before treating it as one person.
            </p>
          </div>
        </div>
      </div>
    </Panel>
  );
}

export function WebFootnote() {
  return (
    <p className="font-mono flex items-center gap-2 text-[10.5px] tracking-wider text-mist-600">
      <Globe className="h-3.5 w-3.5" />
      TELEMETRY SOURCED LIVE · CLOUDFLARE + GOOGLE DOH · GRAVATAR CDN
    </p>
  );
}
