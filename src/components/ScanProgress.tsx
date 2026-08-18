import { Activity, CheckCircle2, CircleDashed, Loader2, XCircle } from "lucide-react";
import { motion } from "framer-motion";
import { Panel, cn } from "./ui";

export type CheckId = "parse" | "mx" | "txt" | "dmarc" | "ns" | "web" | "avatar" | "enum";
export type CheckStatus = "queued" | "running" | "done" | "error";

export interface CheckState {
  id: CheckId;
  label: string;
  status: CheckStatus;
  detail?: string;
}

function Reticle({ size = 150 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 120 120" fill="none" aria-hidden="true">
      <circle cx="60" cy="60" r="52" stroke="#1c3049" strokeWidth="1" />
      <circle cx="60" cy="60" r="38" stroke="#1c3049" strokeWidth="1" strokeDasharray="4 5" />
      <g className="animate-spin-slow" style={{ transformOrigin: "60px 60px" }}>
        <circle cx="60" cy="60" r="25" stroke="#40e2c6" strokeWidth="1.4" strokeDasharray="10 70" strokeLinecap="round" />
        <circle cx="60" cy="60" r="46" stroke="#40e2c6" strokeWidth="1" strokeDasharray="18 271" strokeLinecap="round" opacity="0.7" />
      </g>
      <path d="M60 4v14M60 102v14M4 60h14M102 60h14" stroke="#ffb454" strokeWidth="1.6" />
      <circle cx="60" cy="60" r="3" fill="#40e2c6" />
      <circle cx="60" cy="60" r="8" stroke="#40e2c6" strokeWidth="1" opacity="0.6" />
    </svg>
  );
}

export function EmptyDossier() {
  return (
    <motion.div
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: "easeOut" }}
      className="grid grid-cols-1 gap-4 lg:grid-cols-12"
    >
      <div className="relative flex flex-col items-center justify-center gap-4 overflow-hidden border border-dashed border-edge bg-abyss-900/50 px-6 py-12 lg:col-span-5">
        <Reticle />
        <div className="text-center">
          <p className="font-display text-[15px] font-semibold tracking-[0.28em] text-mist-300">
            NO TARGET LOCKED
          </p>
          <p className="font-mono mt-2 max-w-[300px] text-[11.5px] leading-relaxed text-mist-600">
            Acquire an email address above. OSNIT sweeps DNS telemetry, auth posture, avatar
            exposure and alias space — entirely from open sources.
          </p>
        </div>
        <p className="font-mono text-[10px] tracking-[0.24em] text-mist-600">
          <span className="text-signal-500">▮</span> SYSTEM IDLE<span className="animate-blink">_</span>
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
        {[
          { code: "01", title: "IDENTITY DOSSIER", rows: 4 },
          { code: "02", title: "DNS TELEMETRY", rows: 5 },
          { code: "03", title: "AUTH POSTURE", rows: 4 },
          { code: "04", title: "ENUMERATION", rows: 5 },
        ].map((box) => (
          <div
            key={box.code}
            className="border border-dashed border-edge bg-abyss-900/40 p-4 transition-colors hover:border-mist-600/50"
          >
            <div className="mb-4 flex items-center justify-between">
              <span className="font-display text-[11px] font-semibold tracking-[0.22em] text-mist-500">
                {box.title}
              </span>
              <span className="font-mono text-[10px] text-mist-600">[{box.code}] STANDBY</span>
            </div>
            <div className="space-y-2.5">
              {Array.from({ length: box.rows }).map((_, i) => (
                <div
                  key={i}
                  className="skeleton-line h-2.5"
                  style={{ width: `${88 - ((i * 17) % 40)}%`, animationDelay: `${i * 0.18}s` }}
                />
              ))}
            </div>
          </div>
        ))}
      </div>
    </motion.div>
  );
}

const STATUS_ICON: Record<CheckStatus, React.ReactNode> = {
  queued: <CircleDashed className="h-4 w-4 text-mist-600" />,
  running: <Loader2 className="h-4 w-4 animate-spin text-ember-400" />,
  done: <CheckCircle2 className="h-4 w-4 text-signal-400" />,
  error: <XCircle className="h-4 w-4 text-flare-400" />,
};

export function ScanGrid({ checks, elapsedMs }: { checks: CheckState[]; elapsedMs: number }) {
  const finished = checks.filter((c) => c.status === "done" || c.status === "error").length;
  const pct = Math.round((finished / checks.length) * 100);

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
      className="grid grid-cols-1 gap-4 lg:grid-cols-12"
    >
      <Panel
        title="SCAN MANIFEST"
        code={`PRG ${String(pct).padStart(3, "0")}%`}
        icon={<Activity className="h-4 w-4" />}
        className="lg:col-span-5"
        accent="text-ember-400"
      >
        <div className="mb-4">
          <div className="h-1 w-full overflow-hidden bg-abyss-950">
            <div
              className="h-full bg-gradient-to-r from-signal-600 to-signal-400 transition-all duration-300"
              style={{ width: `${pct}%` }}
            />
          </div>
          <div className="font-mono mt-2 flex justify-between text-[10.5px] tracking-wider text-mist-600">
            <span>
              {finished}/{checks.length} CHECKS · T+{(elapsedMs / 1000).toFixed(1)}s
            </span>
            <span className="text-ember-400">
              {pct < 100 ? "SWEEPING…" : "COMPILING"}
              <span className="animate-blink">▊</span>
            </span>
          </div>
        </div>

        <ul className="space-y-1">
          {checks.map((c, i) => (
            <motion.li
              key={c.id}
              initial={{ opacity: 0, x: -8 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: i * 0.04, duration: 0.25 }}
              className={cn(
                "flex items-center gap-3 border px-3 py-2 transition-colors",
                c.status === "running"
                  ? "border-ember-500/40 bg-ember-500/5"
                  : "border-transparent",
              )}
            >
              <span className="font-mono w-6 shrink-0 text-[10px] text-mist-600">
                {String(i + 1).padStart(2, "0")}
              </span>
              {STATUS_ICON[c.status]}
              <span
                className={cn(
                  "font-mono flex-1 truncate text-[12px]",
                  c.status === "queued" ? "text-mist-600" : "text-mist-300",
                  c.status === "error" && "text-flare-300",
                )}
              >
                {c.label}
              </span>
              {c.detail && (
                <span className="font-mono hidden max-w-[160px] truncate text-[10.5px] text-mist-600 sm:block">
                  {c.detail}
                </span>
              )}
            </motion.li>
          ))}
        </ul>
      </Panel>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
        {["IDENTITY DOSSIER", "DNS TELEMETRY", "AUTH POSTURE", "ENUMERATION"].map((title, i) => (
          <div key={title} className="border border-dashed border-edge bg-abyss-900/40 p-4">
            <div className="mb-4 flex items-center justify-between">
              <span className="font-display text-[11px] font-semibold tracking-[0.22em] text-mist-500">
                {title}
              </span>
              <span className="relative flex h-2 w-2">
                <span className="animate-ping-soft absolute inline-flex h-full w-full rounded-full bg-ember-400" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-ember-500" />
              </span>
            </div>
            <div className="space-y-2.5">
              {Array.from({ length: 4 + (i % 2) }).map((_, r) => (
                <div
                  key={r}
                  className="skeleton-line h-2.5"
                  style={{ width: `${90 - ((r * 19 + i * 11) % 42)}%`, animationDelay: `${(r + i) * 0.12}s` }}
                />
              ))}
            </div>
          </div>
        ))}
      </div>
    </motion.div>
  );
}
