import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  CheckCircle2,
  Download,
  FileJson,
  Radio,
  RefreshCw,
  ShieldAlert,
  Wifi,
  WifiOff,
} from "lucide-react";
import { queryA, queryDmarc, queryMx, queryNs, queryTxt } from "./lib/dns";
import {
  analyzeIntel,
  buildAliases,
  gravatarFor,
  parseEmail,
  type DnsSnapshot,
  type EmailParts,
  type GravatarResult,
} from "./lib/analysis";
import { buildMarkdown, copyText, downloadFile } from "./lib/report";
import { TargetBar } from "./components/TargetBar";
import { EmptyDossier, ScanGrid, type CheckId, type CheckState } from "./components/ScanProgress";
import { DnsPanel, EnumPanel, IdentityPanel, VerdictPanel, WebFootnote } from "./components/ResultsPanels";
import { HistorySection, loadHistory, saveHistory, type HistoryEntry } from "./components/HistorySection";
import { cn } from "./components/ui";

/* ------------------------------------------------------------------ types */

interface Outcome {
  parts: EmailParts;
  dns: DnsSnapshot;
  gravatar: GravatarResult;
  durationMs: number;
  failedCount: number;
}

interface Toast {
  id: number;
  msg: string;
  kind: "ok" | "err";
}

type Phase = "idle" | "scanning" | "done";

const CHECK_LABELS: Record<CheckId, string> = {
  parse: "Target parse & mailbox fingerprint",
  mx: "MX telemetry — provider attribution",
  txt: "TXT sweep — SPF policy extraction",
  dmarc: "DMARC posture at _dmarc.<domain>",
  ns: "NS records — hosting delegation",
  web: "A records — web footprint",
  avatar: "Avatar exposure — Gravatar sweep",
  enum: "Alias & handle enumeration",
};

const CHECK_ORDER: CheckId[] = ["parse", "mx", "txt", "dmarc", "ns", "web", "avatar", "enum"];

const DNS_SNAPSHOT_KEY: Partial<Record<CheckId, "mx" | "a" | "ns" | "txt">> = {
  mx: "mx",
  txt: "txt",
  ns: "ns",
  web: "a",
};

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function BrandMark() {
  return (
    <svg width="34" height="34" viewBox="0 0 34 34" fill="none" aria-hidden="true">
      <circle cx="17" cy="17" r="12" stroke="#40e2c6" strokeWidth="1.6" strokeDasharray="5.5 4" />
      <circle cx="17" cy="17" r="3.2" fill="#40e2c6" />
      <path d="M17 1.5v6M17 26.5v6M1.5 17h6M26.5 17h6" stroke="#ffb454" strokeWidth="1.6" />
    </svg>
  );
}

/* -------------------------------------------------------------------- app */

export default function App() {
  const [query, setQuery] = useState("");
  const [targetError, setTargetError] = useState<string | null>(null);
  const [phase, setPhase] = useState<Phase>("idle");
  const [checks, setChecks] = useState<CheckState[]>([]);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const [retrying, setRetrying] = useState<CheckId | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [online, setOnline] = useState(() => navigator.onLine);
  const [clock, setClock] = useState(() => new Date());
  const toastId = useRef(0);
  const scanningRef = useRef(false);

  useEffect(() => {
    const t = setInterval(() => setClock(new Date()), 1000);
    const on = () => setOnline(true);
    const off = () => setOnline(false);
    window.addEventListener("online", on);
    window.addEventListener("offline", off);
    return () => {
      clearInterval(t);
      window.removeEventListener("online", on);
      window.removeEventListener("offline", off);
    };
  }, []);

  useEffect(() => saveHistory(history), [history]);

  const pushToast = useCallback((msg: string, kind: "ok" | "err" = "ok") => {
    const id = ++toastId.current;
    setToasts((t) => [...t.slice(-3), { id, msg, kind }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 2800);
  }, []);

  const analysis = useMemo(
    () => (outcome ? analyzeIntel(outcome.parts, outcome.dns, outcome.gravatar) : null),
    [outcome],
  );

  /* ------------------------------------------------------- scan engine */

  const runScan = useCallback(
    async (raw: string) => {
      if (scanningRef.current) return;
      const parts = parseEmail(raw);
      if (!parts) {
        setTargetError(`“${raw.trim()}” does not parse as a valid RFC 5322 address.`);
        return;
      }
      scanningRef.current = true;
      setTargetError(null);
      setOutcome(null);
      setPhase("scanning");
      setQuery(parts.address);
      setChecks(CHECK_ORDER.map((id) => ({ id, label: CHECK_LABELS[id], status: "queued" })));

      const dns: DnsSnapshot = {
        mx: { status: "ok", records: [] },
        a: { status: "ok", records: [] },
        ns: { status: "ok", records: [] },
        txt: { status: "ok", records: [] },
        dmarc: { status: "ok", raw: null },
      };
      const grav: GravatarResult = { status: "ok", exists: false, ...gravatarFor(parts.address) };

      const setStatus = (id: CheckId, status: CheckState["status"], detail?: string) =>
        setChecks((prev) => prev.map((c) => (c.id === id ? { ...c, status, detail: detail ?? c.detail } : c)));

      const start = performance.now();
      setElapsedMs(0);
      const ticker = setInterval(() => setElapsedMs(performance.now() - start), 100);

      const tasks: Record<CheckId, () => Promise<void>> = {
        parse: async () => {
          await sleep(300);
          setStatus("parse", "done", `${parts.local} @ ${parts.domain}`);
        },
        mx: async () => {
          try {
            const records = await queryMx(parts.domain);
            dns.mx = { status: "ok", records };
            setStatus("mx", "done", `${records.length} MX`);
          } catch {
            dns.mx.status = "error";
            setStatus("mx", "error", "resolver failed");
          }
        },
        txt: async () => {
          try {
            const records = await queryTxt(parts.domain);
            dns.txt = { status: "ok", records };
            setStatus("txt", "done", `${records.length} TXT`);
          } catch {
            dns.txt.status = "error";
            setStatus("txt", "error", "resolver failed");
          }
        },
        dmarc: async () => {
          try {
            const raw = await queryDmarc(parts.domain);
            dns.dmarc = { status: "ok", raw };
            setStatus("dmarc", "done", raw ? "record found" : "no record");
          } catch {
            dns.dmarc.status = "error";
            setStatus("dmarc", "error", "resolver failed");
          }
        },
        ns: async () => {
          try {
            const records = await queryNs(parts.domain);
            dns.ns = { status: "ok", records };
            setStatus("ns", "done", `${records.length} NS`);
          } catch {
            dns.ns.status = "error";
            setStatus("ns", "error", "resolver failed");
          }
        },
        web: async () => {
          try {
            const records = await queryA(parts.domain);
            dns.a = { status: "ok", records };
            setStatus("web", "done", `${records.length} A`);
          } catch {
            dns.a.status = "error";
            setStatus("web", "error", "resolver failed");
          }
        },
        avatar: async () => {
          try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 5000);
            const res = await fetch(grav.url, { signal: ctrl.signal });
            clearTimeout(t);
            grav.exists = res.ok;
            grav.status = "ok";
            setStatus("avatar", "done", res.ok ? "avatar exposed" : "no avatar");
          } catch {
            grav.status = "error";
            setStatus("avatar", "error", "cdn unreachable");
          }
        },
        enum: async () => {
          await sleep(340);
          setStatus("enum", "done", `${buildAliases(parts.local).length} aliases`);
        },
      };

      await Promise.all(
        CHECK_ORDER.map((id, i) =>
          sleep(i * 210).then(async () => {
            setStatus(id, "running");
            await tasks[id]();
          }),
        ),
      );

      clearInterval(ticker);
      const durationMs = Math.round(performance.now() - start);
      setElapsedMs(durationMs);

      const failedCount = CHECK_ORDER.filter((id) => {
        const key = DNS_SNAPSHOT_KEY[id];
        if (key) return dns[key].status === "error";
        if (id === "dmarc") return dns.dmarc.status === "error";
        if (id === "avatar") return grav.status === "error";
        return false;
      }).length;

      setOutcome({ parts, dns, gravatar: { ...grav }, durationMs, failedCount });
      setPhase("done");

      const report = analyzeIntel(parts, dns, grav);
      const now = new Date().toISOString();
      setHistory((prev) => {
        const existing = prev.find((e) => e.email === parts.address);
        const entry: HistoryEntry = {
          id: existing?.id ?? `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`,
          email: parts.address,
          at: now,
          score: report.score,
          grade: report.grade,
          pinned: existing?.pinned ?? false,
        };
        return [entry, ...prev.filter((e) => e.email !== parts.address)].slice(0, 30);
      });

      if (failedCount > 0) {
        pushToast(`Sweep complete — ${failedCount} lookup(s) failed, retry from the DNS panel`, "err");
      } else {
        pushToast(`Sweep complete · ${parts.address} → ${report.grade}`);
      }
      scanningRef.current = false;
    },
    [pushToast],
  );

  /* ------------------------------------------------------ single retry */

  const retryCheck = useCallback(
    async (id: CheckId) => {
      if (!outcome || retrying) return;
      const domain = outcome.parts.domain;
      setRetrying(id);
      setChecks((prev) => prev.map((c) => (c.id === id ? { ...c, status: "running" } : c)));
      const dns = { ...outcome.dns };
      try {
        if (id === "mx") dns.mx = { status: "ok", records: await queryMx(domain) };
        else if (id === "txt") dns.txt = { status: "ok", records: await queryTxt(domain) };
        else if (id === "dmarc") dns.dmarc = { status: "ok", raw: await queryDmarc(domain) };
        else if (id === "ns") dns.ns = { status: "ok", records: await queryNs(domain) };
        else if (id === "web") dns.a = { status: "ok", records: await queryA(domain) };
        const key = DNS_SNAPSHOT_KEY[id];
        const detail =
          id === "dmarc"
            ? dns.dmarc.raw
              ? "record found"
              : "no record"
            : key
              ? `${dns[key].records.length} ${id.toUpperCase()}`
              : "ok";
        setChecks((prev) => prev.map((c) => (c.id === id ? { ...c, status: "done", detail } : c)));
        setOutcome({ ...outcome, dns, failedCount: Math.max(0, outcome.failedCount - 1) });
        pushToast(`${id.toUpperCase()} lookup recovered`);
      } catch {
        setChecks((prev) => prev.map((c) => (c.id === id ? { ...c, status: "error" } : c)));
        pushToast(`${id.toUpperCase()} still unreachable`, "err");
      } finally {
        setRetrying(null);
      }
    },
    [outcome, retrying, pushToast],
  );

  /* ------------------------------------------------------ report actions */

  const downloadReport = useCallback(() => {
    if (!outcome || !analysis) return;
    const md = buildMarkdown(outcome.parts, outcome.dns, outcome.gravatar, analysis);
    downloadFile(`osnit-${outcome.parts.domain}-${Date.now().toString(36)}.md`, md);
    pushToast("Report downloaded (.md)");
  }, [outcome, analysis, pushToast]);

  const copyJson = useCallback(async () => {
    if (!outcome || !analysis) return;
    const payload = {
      toolkit: "OSNIT — Open Source Network Intelligence Toolkit",
      module: "email-recon",
      target: outcome.parts,
      generatedAt: new Date().toISOString(),
      verdict: { score: analysis.score, grade: analysis.grade },
      findings: analysis.findings,
      mailClass: analysis.mailClass,
      vendor: analysis.vendor,
      dns: outcome.dns,
      gravatar: { status: outcome.gravatar.status, exists: outcome.gravatar.exists, hash: outcome.gravatar.hash },
      aliases: analysis.aliases.map((a) => `${a}@${outcome.parts.domain}`),
    };
    const ok = await copyText(JSON.stringify(payload, null, 2));
    pushToast(ok ? "JSON telemetry copied to clipboard" : "Clipboard unavailable", ok ? "ok" : "err");
  }, [outcome, analysis, pushToast]);

  const busy = phase === "scanning";
  const finishedCount = checks.filter((c) => c.status === "done" || c.status === "error").length;

  /* ---------------------------------------------------------------- render */

  return (
    <div className="relative min-h-screen overflow-x-clip">
      {/* ambient sweep line */}
      <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden" aria-hidden="true">
        <div className="animate-sweep absolute inset-x-0 top-0 h-28 bg-gradient-to-b from-transparent via-signal-500/[0.045] to-transparent" />
      </div>

      <div className="relative z-10 mx-auto max-w-[1180px] px-4 pb-16 sm:px-6">
        {/* ------------------------------------------------ header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-edge-soft py-5">
          <div className="flex items-center gap-3.5">
            <BrandMark />
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="font-display text-xl font-bold tracking-[0.24em] text-mist-100">OSNIT</h1>
                <span className="font-mono border border-signal-600/50 bg-signal-600/10 px-1.5 py-0.5 text-[9.5px] tracking-[0.18em] text-signal-300">
                  v2.1
                </span>
              </div>
              <p className="font-mono mt-0.5 text-[10px] tracking-[0.2em] text-mist-600">
                OPEN SOURCE NETWORK INTELLIGENCE TOOLKIT · EMAIL RECON
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <span
              className={cn(
                "font-mono flex items-center gap-2 border px-2.5 py-1.5 text-[10.5px] tracking-[0.16em]",
                online ? "border-signal-600/50 text-signal-300" : "border-flare-500/50 text-flare-300",
              )}
            >
              {online ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
              {online ? "NET-LINK" : "OFFLINE"}
            </span>
            <span className="font-mono hidden items-center gap-2 text-[11.5px] text-mist-500 sm:flex">
              <Radio className="h-3.5 w-3.5 text-ember-400" />
              {clock.toISOString().slice(11, 19)} UTC
            </span>
          </div>
        </header>

        {/* ------------------------------------------------ target bar */}
        <div className="mt-6">
          <TargetBar
            value={query}
            onChange={(v) => {
              setQuery(v);
              if (targetError) setTargetError(null);
            }}
            onSubmit={runScan}
            busy={busy}
            error={targetError}
          />
        </div>

        {/* ------------------------------------------------ phases */}
        <main className="mt-6">
          <AnimatePresence mode="wait">
            {phase === "idle" && (
              <motion.div key="idle" exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}>
                <EmptyDossier />
              </motion.div>
            )}

            {phase === "scanning" && (
              <motion.div key="scanning" exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.25 }}>
                <ScanGrid checks={checks} elapsedMs={elapsedMs} />
              </motion.div>
            )}

            {phase === "done" && outcome && analysis && (
              <motion.div
                key={`done-${outcome.parts.address}`}
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35, ease: "easeOut" }}
              >
                {/* manifest strip */}
                <div className="hud-corners mb-4 flex flex-wrap items-center gap-x-5 gap-y-2 border border-edge bg-abyss-900/80 px-4 py-3">
                  <span className="font-mono flex items-center gap-2 text-[11px] text-signal-300">
                    <CheckCircle2 className="h-4 w-4" />
                    SWEEP COMPLETE
                  </span>
                  <span className="font-mono text-[11px] text-mist-500">
                    {finishedCount}/{checks.length} CHECKS · {(outcome.durationMs / 1000).toFixed(1)}s
                  </span>
                  {outcome.failedCount > 0 ? (
                    <span className="font-mono flex items-center gap-1.5 text-[11px] text-ember-300">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      PARTIAL TELEMETRY · {outcome.failedCount} FAILED
                    </span>
                  ) : (
                    <span className="font-mono text-[11px] text-mist-600">FULL TELEMETRY</span>
                  )}
                  <span className="ml-auto flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => runScan(outcome.parts.address)}
                      className="font-mono flex items-center gap-1.5 border border-edge px-2.5 py-1.5 text-[10.5px] tracking-wider text-mist-300 transition-colors hover:border-signal-600/60 hover:text-signal-300"
                    >
                      <RefreshCw className="h-3 w-3" />
                      RE-SCAN
                    </button>
                    <button
                      type="button"
                      onClick={downloadReport}
                      className="font-mono flex items-center gap-1.5 border border-edge px-2.5 py-1.5 text-[10.5px] tracking-wider text-mist-300 transition-colors hover:border-signal-600/60 hover:text-signal-300"
                    >
                      <Download className="h-3 w-3" />
                      REPORT .MD
                    </button>
                    <button
                      type="button"
                      onClick={copyJson}
                      className="font-mono flex items-center gap-1.5 border border-radar-500/50 bg-radar-500/10 px-2.5 py-1.5 text-[10.5px] tracking-wider text-radar-300 transition-colors hover:bg-radar-500/20"
                    >
                      <FileJson className="h-3 w-3" />
                      COPY JSON
                    </button>
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                  <div className="space-y-4 lg:col-span-5">
                    <VerdictPanel report={analysis} />
                    <IdentityPanel
                      key={`id-${outcome.parts.address}`}
                      parts={outcome.parts}
                      report={analysis}
                      gravatar={outcome.gravatar}
                    />
                  </div>
                  <div className="space-y-4 lg:col-span-7">
                    <DnsPanel dns={outcome.dns} report={analysis} onRetry={retryCheck} retrying={retrying} />
                    <EnumPanel
                      key={`enum-${outcome.parts.address}`}
                      parts={outcome.parts}
                      report={analysis}
                      onToast={pushToast}
                    />
                  </div>
                </div>

                <div className="mt-4 flex justify-center">
                  <WebFootnote />
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </main>

        {/* ------------------------------------------------ history */}
        <HistorySection
          entries={history}
          onRun={runScan}
          onUpdate={setHistory}
          onToast={pushToast}
        />

        {/* ------------------------------------------------ footer */}
        <footer className="mt-12 flex flex-col items-center gap-2 border-t border-edge-soft pt-6 text-center">
          <p className="font-mono text-[10.5px] tracking-[0.18em] text-mist-600">
            FOR AUTHORIZED SECURITY RESEARCH & DEFENSIVE ASSESSMENTS ONLY
          </p>
          <p className="font-mono text-[10px] tracking-wider text-mist-600/70">
            All telemetry gathered from public sources (DNS-over-HTTPS, Gravatar CDN) · nothing leaves your browser
            except the queries themselves · recon logs persist locally
          </p>
        </footer>
      </div>

      {/* ------------------------------------------------ toasts */}
      <div className="pointer-events-none fixed bottom-5 right-5 z-50 flex w-[300px] flex-col gap-2">
        <AnimatePresence>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              layout
              initial={{ opacity: 0, x: 40, scale: 0.95 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, x: 24, scale: 0.95 }}
              transition={{ duration: 0.22, ease: "easeOut" }}
              className={cn(
                "hud-corners border bg-abyss-850/95 px-3.5 py-2.5 shadow-xl backdrop-blur",
                t.kind === "ok" ? "border-signal-600/50" : "border-flare-500/50",
              )}
            >
              <p className="font-mono flex items-start gap-2 text-[11.5px] leading-snug">
                <span
                  className={cn(
                    "mt-1 inline-block h-1.5 w-1.5 shrink-0 rounded-full",
                    t.kind === "ok" ? "bg-signal-400" : "bg-flare-400",
                  )}
                />
                <span className={t.kind === "ok" ? "text-mist-100" : "text-flare-300"}>{t.msg}</span>
              </p>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
}
