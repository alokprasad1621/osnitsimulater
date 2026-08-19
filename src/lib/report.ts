import type { DnsSnapshot, EmailParts, GravatarResult, IntelReport } from "./analysis";

export function buildMarkdown(
  parts: EmailParts,
  dns: DnsSnapshot,
  gravatar: GravatarResult,
  report: IntelReport,
): string {
  const lines: string[] = [];
  const push = (...xs: string[]) => lines.push(...xs);

  push(
    `# OSNIT Email Recon — ${parts.address}`,
    ``,
    `- Generated: ${new Date().toISOString()}`,
    `- Toolkit: OSNIT (Open Source Network Intelligence Toolkit) — email recon module`,
    ``,
    `## Verdict`,
    ``,
    `- **Score:** ${report.score}/100 — **${report.grade}**`,
    `- Mail class: ${report.mailClass}${report.vendor ? ` · Provider: ${report.vendor}` : ""}`,
    report.isRoleAccount ? `- Role mailbox: yes` : `- Role mailbox: no`,
    ``,
    `### Findings`,
    ``,
  );
  for (const f of report.findings) {
    push(`- [${f.severity.toUpperCase()}] **${f.title}** — ${f.detail}`);
  }

  push(``, `## DNS telemetry`, ``);

  if (dns.mx.status === "ok") {
    push(`### MX`);
    if (dns.mx.records.length === 0) push(`- (no records)`);
    for (const r of dns.mx.records) push(`- ${r.priority} ${r.host}`);
    push(``);
  } else push(`### MX`, `- lookup failed`, ``);

  push(`### SPF`);
  push(report.spf.raw ? `- \`${report.spf.raw}\`` : `- (none published)`);
  push(``);

  push(`### DMARC`);
  push(
    report.dmarc.raw
      ? `- \`${report.dmarc.raw}\``
      : dns.dmarc.status === "ok"
        ? `- (none published)`
        : `- lookup failed`,
  );
  push(``);

  if (dns.ns.status === "ok") {
    push(`### NS`);
    push(dns.ns.records.length ? dns.ns.records.map((n) => `- ${n}`).join("\n") : `- (none)`);
    push(``);
  }
  if (dns.a.status === "ok") {
    push(`### A`);
    push(dns.a.records.length ? dns.a.records.map((a) => `- ${a}`).join("\n") : `- (none)`);
    push(``);
  }

  push(`## Avatar exposure`, ``);
  push(
    gravatar.status === "ok"
      ? gravatar.exists
        ? `- Gravatar profile image **found** for hash \`${gravatar.hash}\``
        : `- No Gravatar registered for hash \`${gravatar.hash}\``
      : `- Gravatar lookup failed`,
  );
  push(``);

  push(`## Alias candidates`, ``);
  push(report.aliases.map((a) => `- ${a}@${parts.domain}`).join("\n"));
  push(``);

  push(
    `## Manual pivots`,
    ``,
    `- WHOIS: https://www.whois.com/whois/${parts.domain}`,
    `- Certificate transparency: https://crt.sh/?q=%25.${parts.domain}`,
    `- URL scan history: https://urlscan.io/search/#domain%3A%22${parts.domain}%22`,
    `- MX toolbox: https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${parts.domain}&run=toolpage`,
    ``,
    `---`,
    `OSNIT reports are recon hypotheses, not facts. Verify before acting.`,
  );

  return lines.join("\n");
}

export function downloadFile(filename: string, content: string, mime = "text/markdown") {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}
