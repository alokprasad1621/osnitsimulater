import { useEffect, useState } from "react";
import { History, Pin, PinOff, Play, Trash2 } from "lucide-react";
import { motion } from "framer-motion";
import type { Grade } from "../lib/analysis";
import { cn } from "./ui";

export interface HistoryEntry {
  id: string;
  email: string;
  at: string;
  score: number;
  grade: Grade;
  pinned: boolean;
}

const STORAGE_KEY = "osnit.reconlog.v1";

export function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as HistoryEntry[];
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((e) => e && typeof e.email === "string").slice(0, 30);
  } catch {
    return [];
  }
}

export function saveHistory(entries: HistoryEntry[]) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(0, 30)));
  } catch {
    /* storage unavailable — session-only mode */
  }
}

function relTime(iso: string): string {
  const diff = Date.now() - new Date(iso).getTime();
  if (Number.isNaN(diff)) return "";
  const m = Math.floor(diff / 60000);
  if (m < 1) return "just now";
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

const GRADE_TEXT: Record<Grade, string> = {
  HARDENED: "text-signal-400 border-signal-600/50",
  MODERATE: "text-radar-400 border-radar-500/50",
  EXPOSED: "text-ember-400 border-ember-500/50",
  CRITICAL: "text-flare-400 border-flare-500/50",
};

export function HistorySection({
  entries,
  onRun,
  onUpdate,
  onToast,
}: {
  entries: HistoryEntry[];
  onRun: (email: string) => void;
  onUpdate: (entries: HistoryEntry[]) => void;
  onToast: (msg: string, kind?: "ok" | "err") => void;
}) {
  const [armClear, setArmClear] = useState(false);

  useEffect(() => {
    if (!armClear) return;
    const t = setTimeout(() => setArmClear(false), 2600);
    return () => clearTimeout(t);
  }, [armClear]);

  const sorted = [...entries].sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.at.localeCompare(a.at));

  return (
    <section className="mt-10">
      <div className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <History className="h-4 w-4 text-mist-500" />
          <h2 className="font-display text-[13px] font-semibold tracking-[0.22em] text-mist-300">
            RECON LOG
          </h2>
          <span className="font-mono border border-edge px-1.5 py-0.5 text-[10px] text-mist-500">
            {entries.length}
          </span>
        </div>
        {entries.length > 0 && (
          <button
            type="button"
            onClick={() => {
              if (!armClear) {
                setArmClear(true);
                return;
              }
              onUpdate([]);
              setArmClear(false);
              onToast("Recon log purged");
            }}
            className={cn(
              "font-mono flex items-center gap-1.5 border px-2.5 py-1 text-[10.5px] tracking-wider transition-colors",
              armClear
                ? "border-flare-500/70 bg-flare-500/10 text-flare-300"
                : "border-edge text-mist-500 hover:border-flare-500/50 hover:text-flare-300",
            )}
          >
            <Trash2 className="h-3 w-3" />
            {armClear ? "CONFIRM PURGE?" : "PURGE"}
          </button>
        )}
      </div>

      {sorted.length === 0 ? (
        <div className="border border-dashed border-edge bg-abyss-900/40 px-4 py-6 text-center">
          <p className="font-mono text-[11.5px] text-mist-600">
            No prior recon. Completed sweeps are journaled here — locally, in this browser only.
          </p>
        </div>
      ) : (
        <ul className="divide-y divide-edge-soft border border-edge-soft bg-abyss-900/50">
          {sorted.map((e) => (
            <motion.li
              key={e.id}
              layout
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              className="group flex flex-wrap items-center gap-x-4 gap-y-1.5 px-4 py-2.5 transition-colors hover:bg-abyss-850/70 sm:flex-nowrap"
            >
              <button
                type="button"
                onClick={() => onRun(e.email)}
                title="Re-run this sweep"
                className="font-mono flex min-w-0 flex-1 items-center gap-3 text-left"
              >
                <Play className="h-3.5 w-3.5 shrink-0 text-mist-600 transition-colors group-hover:text-signal-400" />
                <span className="truncate text-[12.5px] text-mist-300 transition-colors group-hover:text-mist-100">
                  {e.email}
                </span>
              </button>

              <span className={cn("font-mono border px-1.5 py-0.5 text-[10px] tracking-wider", GRADE_TEXT[e.grade])}>
                {e.grade}
              </span>
              <span className="font-mono w-10 text-right text-[11px] text-mist-500">{e.score}/100</span>
              <span className="font-mono hidden w-20 text-right text-[10.5px] text-mist-600 sm:block">
                {relTime(e.at)}
              </span>

              <span className="flex items-center gap-1">
                <button
                  type="button"
                  title={e.pinned ? "Unpin" : "Pin"}
                  onClick={() =>
                    onUpdate(entries.map((x) => (x.id === e.id ? { ...x, pinned: !x.pinned } : x)))
                  }
                  className={cn(
                    "border border-transparent p-1 transition-colors hover:border-edge",
                    e.pinned ? "text-ember-400" : "text-mist-600 hover:text-ember-400",
                  )}
                >
                  {e.pinned ? <PinOff className="h-3.5 w-3.5" /> : <Pin className="h-3.5 w-3.5" />}
                </button>
                <button
                  type="button"
                  title="Delete entry"
                  onClick={() => {
                    onUpdate(entries.filter((x) => x.id !== e.id));
                    onToast(`Purged ${e.email}`);
                  }}
                  className="border border-transparent p-1 text-mist-600 transition-colors hover:border-edge hover:text-flare-400"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </span>
            </motion.li>
          ))}
        </ul>
      )}
    </section>
  );
}
