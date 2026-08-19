/**
 * DNS-over-HTTPS resolver (RFC 8484 dns-json profile).
 * Primary: Cloudflare · Fallback: Google. Both endpoints allow browser CORS.
 * `null` results signal a lookup failure (network/DNS error),
 * empty arrays signal "queried successfully, no records".
 */

export interface MxRecord {
  priority: number;
  host: string;
}

interface DohAnswer {
  name: string;
  type: number;
  data: string;
}

interface DohResponse {
  Status: number;
  Answer?: DohAnswer[];
}

export class DnsLookupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DnsLookupError";
  }
}

async function dohJson(name: string, type: string, timeoutMs = 6500): Promise<string[]> {
  const endpoints = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
  ];

  let lastError: unknown = null;

  for (const url of endpoints) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        headers: { Accept: "application/dns-json" },
        signal: ctrl.signal,
      });
      if (!res.ok) throw new DnsLookupError(`HTTP ${res.status}`);
      const json = (await res.json()) as DohResponse;
      // 0 = NOERROR, 3 = NXDOMAIN (valid answers: none). Anything else → try next resolver.
      if (json.Status !== 0 && json.Status !== 3) {
        throw new DnsLookupError(`resolver status ${json.Status}`);
      }
      return (json.Answer ?? []).map((a) => a.data);
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }

  throw lastError instanceof Error ? lastError : new DnsLookupError("all resolvers unreachable");
}

const cleanHost = (h: string) => h.replace(/\.$/, "").toLowerCase();

/** dns-json TXT answers arrive wrapped in escaped quotes. */
const cleanTxt = (t: string) => t.replace(/^"(.*)"$/, "$1").replace(/\\"/g, '"').replace(/\\\\/g, "\\");

export async function queryMx(domain: string): Promise<MxRecord[]> {
  const data = await dohJson(domain, "MX");
  return data
    .map((line) => {
      const [prio, ...rest] = line.trim().split(/\s+/);
      return { priority: parseInt(prio, 10) || 0, host: cleanHost(rest.join(" ")) };
    })
    .sort((x, y) => x.priority - y.priority);
}

export async function queryA(domain: string): Promise<string[]> {
  const data = await dohJson(domain, "A");
  return data.filter((d) => /^\d+\.\d+\.\d+\.\d+$/.test(d));
}

export async function queryNs(domain: string): Promise<string[]> {
  const data = await dohJson(domain, "NS");
  return data.map(cleanHost);
}

export async function queryTxt(domain: string): Promise<string[]> {
  const data = await dohJson(domain, "TXT");
  return data.map(cleanTxt);
}

/** Returns the DMARC record body, or null when the domain publishes none. */
export async function queryDmarc(domain: string): Promise<string | null> {
  const data = await dohJson(`_dmarc.${domain}`, "TXT");
  const hit = data.map(cleanTxt).find((t) => t.toLowerCase().startsWith("v=dmarc1"));
  return hit ?? null;
}
