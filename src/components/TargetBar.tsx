import { useState } from "react";
import { Crosshair, Loader2, ScanLine } from "lucide-react";
import { cn } from "./ui";

const SAMPLES = [
  { label: "corp / saas", email: "security@github.com" },
  { label: "personal / free", email: "jane.doe@gmail.com" },
  { label: "role mailbox", email: "abuse@cloudflare.com" },
  { label: "disposable", email: "temp@mailinator.com" },
];

export function TargetBar({
  value,
  onChange,
  onSubmit,
  busy,
  error,
}: {
  value: string;
  onChange: (v: string) => void;
  onSubmit: (v: string) => void;
  busy: boolean;
  error: string | null;
}) {
  const [shake, setShake] = useState(0);

  const submit = () => {
    if (busy) return;
    if (!value.trim()) {
      setShake((s) => s + 1);
      return;
    }
    onSubmit(value);
  };

  return (
    <div className="hud-corners relative border border-edge bg-abyss-900/80 p-4 sm:p-5">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Crosshair className="h-4 w-4 text-ember-400" />
          <span className="font-display text-[13px] font-semibold tracking-[0.22em] text-mist-100">
            TARGET ACQUISITION
          </span>
        </div>
        <span className="font-mono hidden text-[10px] tracking-[0.2em] text-mist-600 sm:block">
          RFC 5322 · CASE-INSENSITIVE
        </span>
      </div>

      <div
        key={shake}
        className={cn(
          "flex flex-col gap-2.5 sm:flex-row sm:items-stretch",
          shake > 0 && !value.trim() && "animate-shake",
        )}
      >
        <div
          className={cn(
            "flex flex-1 items-center gap-3 border bg-abyss-950/80 px-3.5 transition-colors",
            error ? "border-flare-500/70" : "border-edge focus-within:border-signal-600/70",
          )}
        >
          <span className="font-mono select-none text-[13px] text-signal-500">target://</span>
          <input
            value={value}
            onChange={(e) => onChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") submit();
            }}
            placeholder="name@domain.tld"
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            className="font-mono w-full bg-transparent py-3 text-[15px] text-mist-100 placeholder:text-mist-600 focus:outline-none sm:text-base"
            aria-label="Email address to investigate"
          />
          {busy && <Loader2 className="h-4 w-4 shrink-0 animate-spin text-signal-400" />}
        </div>

        <button
          type="button"
          onClick={submit}
          disabled={busy}
          className={cn(
            "font-display group relative flex items-center justify-center gap-2.5 overflow-hidden border px-6 py-3 text-[13px] font-semibold tracking-[0.2em] transition-all",
            busy
              ? "cursor-wait border-signal-600/40 bg-signal-600/10 text-signal-300"
              : "border-signal-500 bg-signal-500/15 text-signal-300 hover:bg-signal-500/25 hover:text-signal-300 active:scale-[0.98]",
          )}
        >
          <ScanLine className={cn("h-4 w-4", busy && "animate-pulse")} />
          {busy ? "SCANNING" : "RUN RECON"}
        </button>
      </div>

      {error && (
        <p className="font-mono mt-2.5 flex items-center gap-2 text-[12px] text-flare-300">
          <span className="inline-block h-1.5 w-1.5 rounded-full bg-flare-400" />
          {error}
        </p>
      )}

      <div className="mt-3.5 flex flex-wrap items-center gap-2">
        <span className="font-mono text-[10px] tracking-[0.2em] text-mist-600">QUICK LOCK:</span>
        {SAMPLES.map((s) => (
          <button
            key={s.email}
            type="button"
            disabled={busy}
            onClick={() => {
              onChange(s.email);
              onSubmit(s.email);
            }}
            className="group flex items-center gap-2 border border-edge bg-abyss-800/70 px-2.5 py-1 transition-colors hover:border-ember-500/60 disabled:opacity-40"
          >
            <span className="font-mono text-[10px] tracking-wider text-ember-400/90">{s.label}</span>
            <span className="font-mono text-[11px] text-mist-300 group-hover:text-mist-100">{s.email}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
