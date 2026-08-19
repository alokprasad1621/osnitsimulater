import { useState, type ReactNode } from "react";
import { Check, Copy, ExternalLink } from "lucide-react";
import type { Severity } from "../lib/analysis";
import { copyText } from "../lib/report";

export const cn = (...xs: Array<string | false | null | undefined>) =>
  xs.filter(Boolean).join(" ");

export function Panel({
  title,
  code,
  icon,
  children,
  className,
  accent = "text-signal-400",
}: {
  title: string;
  code: string;
  icon: ReactNode;
  children: ReactNode;
  className?: string;
  accent?: string;
}) {
  return (
    <section
      className={cn(
        "hud-corners relative border border-edge-soft bg-abyss-850/85 shadow-[0_18px_50px_-30px_rgba(0,0,0,0.9)]",
        className,
      )}
    >
      <header className="flex items-center justify-between gap-3 border-b border-edge-soft bg-abyss-900/60 px-4 py-2.5">
        <div className="flex min-w-0 items-center gap-2.5">
          <span className={accent}>{icon}</span>
          <h2 className="font-display truncate text-[13px] font-semibold tracking-[0.16em] text-mist-100">
            {title}
          </h2>
        </div>
        <span className="font-mono shrink-0 text-[10px] tracking-[0.22em] text-mist-600">{code}</span>
      </header>
      <div className="p-4">{children}</div>
    </section>
  );
}

export const SEVERITY_META: Record<
  Severity,
  { label: string; text: string; dot: string; ring: string }
> = {
  good: { label: "OK", text: "text-signal-400", dot: "bg-signal-400", ring: "border-signal-600/40" },
  info: { label: "INFO", text: "text-radar-400", dot: "bg-radar-400", ring: "border-radar-500/40" },
  warn: { label: "WARN", text: "text-ember-400", dot: "bg-ember-400", ring: "border-ember-500/40" },
  bad: { label: "CRIT", text: "text-flare-400", dot: "bg-flare-400", ring: "border-flare-500/40" },
};

export function SeverityChip({ severity }: { severity: Severity }) {
  const m = SEVERITY_META[severity];
  return (
    <span
      className={cn(
        "font-mono inline-flex items-center gap-1.5 border px-1.5 py-0.5 text-[10px] tracking-[0.14em]",
        m.text,
        m.ring,
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", m.dot)} />
      {m.label}
    </span>
  );
}

export function CopyButton({
  text,
  onToast,
  label = "copy",
  className,
}: {
  text: string;
  onToast: (msg: string, kind?: "ok" | "err") => void;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await copyText(text);
        if (ok) {
          setCopied(true);
          onToast(`Copied · ${text.length > 42 ? text.slice(0, 42) + "…" : text}`);
          setTimeout(() => setCopied(false), 1400);
        } else {
          onToast("Clipboard unavailable in this browser", "err");
        }
      }}
      className={cn(
        "font-mono inline-flex items-center gap-1.5 border border-edge px-2 py-1 text-[11px] tracking-wider text-mist-300 transition-colors hover:border-signal-600/60 hover:text-signal-300",
        className,
      )}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-signal-400" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "COPIED" : label.toUpperCase()}
    </button>
  );
}

export function ExtLink({ href, children, className }: { href: string; children: ReactNode; className?: string }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={cn(
        "group inline-flex items-center gap-1.5 border border-edge bg-abyss-900/70 px-2.5 py-1.5 text-[12px] text-mist-300 transition-all hover:border-radar-500/60 hover:text-radar-300",
        className,
      )}
    >
      {children}
      <ExternalLink className="h-3 w-3 opacity-50 transition-opacity group-hover:opacity-100" />
    </a>
  );
}

export function Tag({ children, tone = "dim" }: { children: ReactNode; tone?: "teal" | "sky" | "amber" | "red" | "dim" }) {
  const tones: Record<string, string> = {
    teal: "border-signal-600/50 text-signal-300 bg-signal-600/10",
    sky: "border-radar-500/50 text-radar-300 bg-radar-500/10",
    amber: "border-ember-500/50 text-ember-300 bg-ember-500/10",
    red: "border-flare-500/50 text-flare-300 bg-flare-500/10",
    dim: "border-edge text-mist-500 bg-abyss-900/60",
  };
  return (
    <span className={cn("font-mono inline-flex items-center border px-2 py-0.5 text-[10.5px] tracking-[0.12em]", tones[tone])}>
      {children}
    </span>
  );
}
