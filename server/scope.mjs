// ScopeGuard: the code half of "stay in scope".
//
// The prompt asks the model to stay inside the engagement; this refuses the call when it does not.
// It is defence in depth, not a sandbox - the operator is still the one who points the tool at
// systems they may test.
//
// Ported from pentestkit's guardrails.py (MIT, (c) 2026 lordx64), via the RedWatch module, and
// adapted to the way scope is written here: a free-text engagement file rather than a structured
// config. Directives are read from dedicated lines, and everything else keeps the old behaviour - a
// URL in the scope turns its host on, prose without URLs enforces no network at all.
//
// Nothing here is offensive-only: it constrains where the agent may read, so it belongs in a
// defensive build as much as in a hunting one.
//
// Rules, in the order they are applied:
//   deny-host  a glob that always wins
//   literal IP only if it is inside a `cidr:` line or listed as a host
//   host       exact, or `*.suffix`, or anything inside an auto-zone (the parent domain of a
//              configured host, so `app.staging.example.com` opens `*.staging.example.com` and
//              never the unrelated apex)
//   port       only when `port:` lines exist, otherwise any
//   deny-path  a glob on the URL path
//
// CLI arguments are scanned for smuggled hosts too, because `curl https://elsewhere/x` typed into a
// scoped run is the easy way out of scope. Script bodies (`node -e`, `python3 -c`) only yield URLs
// and IPs: their dotted identifiers (`urllib.request`) are not hosts.

import net from 'node:net';

// The payload server is operator infrastructure, not the target: the target has to be able to
// fetch from it, and so do our own probes. Its ports are allowed even when `port:` pins a set.
export const PAYLOAD_PORTS = new Set([55470, 8848]);
const PAYLOAD_HOSTS = new Set(['host.docker.internal']);
const loopback = (h) => h === 'localhost' || h === '::1' || h === '0.0.0.0' || /^127\./.test(h) || /^::ffff:127\./.test(h);
const OPERATOR_HOSTS = (h) => PAYLOAD_HOSTS.has(h) || loopback(h);

const HOST_RE = /\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b/gi;
const HOSTPORT_RE = /^(?<host>[^:/\[\]]+|\[[^\]]+\])(?::(?<port>\d+))?$/;
// Crude token scan for CLI args. The script variant is URL/IP only.
const TOKEN_RE = /https?:\/\/[^\s'"<>|;&]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?/gi;
const URL_IP_RE = /https?:\/\/[^\s'"<>|;&]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/gi;
const SCRIPT_BINARIES = new Set(['python', 'python3', 'node', 'jsfuck', 'py', 'deno', 'bun', 'ruby', 'perl']);
// File-ish tokens that the host pattern would otherwise read as domains.
const FILE_EXT = /\.(?:txt|json|html?|py|mjs|cjs|jsx?|tsx?|php\d?|phtml|sh|ps1|bat|cmd|xml|md|log|csv|ya?ml|conf|ini|toml|sql|db|sqlite\d?|zip|tar|gz|tgz|png|jpe?g|gif|svg|webp|pdf|docx?|xlsx?|pptx?|mp[34]|wav|lua|wasm|jar|exe|dll|so|bin|pem|cer|pfx|pcap|apk|ipa)$/i;

const normHost = (h) => String(h || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
const isIp = (h) => net.isIP(h) !== 0;

// ---- glob ------------------------------------------------------------------
const globCache = new Map();
function globRe(pat, ci = true) {
  const key = `${ci ? 'i' : 's'}:${pat}`;
  const hit = globCache.get(key);
  if (hit) return hit;
  const src = '^' + String(pat).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  const re = new RegExp(src, ci ? 'i' : '');
  if (globCache.size > 400) globCache.clear();
  globCache.set(key, re);
  return re;
}
const globMatch = (s, pat) => globRe(pat).test(String(s));

// ---- ip / cidr -------------------------------------------------------------
function ipBytes(host) {
  const fam = net.isIP(host);
  if (fam === 4) {
    const b = new Uint8Array(4);
    host.split('.').forEach((p, i) => { b[i] = Number(p) & 0xff; });
    return b;
  }
  if (fam !== 6) return null;
  const h = host.replace(/%.*$/, '');
  const [head, tail] = h.split('::');
  const groups = (head || '').split(':').filter(Boolean);
  const last = tail ? tail.split(':').filter(Boolean) : [];
  const out = [];
  const push = (g) => {
    if (g.includes('.')) {
      const p = g.split('.').map(Number);
      out.push(((p[0] << 8) | p[1]).toString(16), ((p[2] << 8) | p[3]).toString(16));
    } else out.push(g || '0');
  };
  groups.forEach(push);
  const fill = Math.max(0, 8 - groups.length - last.length - (host.includes('.') ? 1 : 0));
  for (let i = 0; i < fill; i++) out.push('0');
  last.forEach(push);
  const b = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const v = parseInt(out[i] || '0', 16);
    b[i * 2] = (v >> 8) & 0xff;
    b[i * 2 + 1] = v & 0xff;
  }
  return b;
}

function parseCidr(one) {
  const raw = String(one).trim();
  const [base, lenRaw] = raw.split('/');
  const host = normHost(base);
  const bytes = ipBytes(host);
  if (!bytes) return null;
  const max = bytes.length * 8;
  const declared = lenRaw == null || lenRaw === '' ? max : Number(lenRaw);
  if (!Number.isInteger(declared) || declared < 0 || declared > max) return null;
  return { bytes, prefix: declared };
}

function inCidr(host, cidr) {
  const b = ipBytes(host);
  if (!b || b.length !== cidr.bytes.length) return false;
  let bits = cidr.prefix;
  for (let i = 0; i < b.length && bits > 0; i++) {
    const take = Math.min(8, bits);
    const mask = take === 8 ? 0xff : (0xff << (8 - take)) & 0xff;
    if ((b[i] & mask) !== (cidr.bytes[i] & mask)) return false;
    bits -= take;
  }
  return true;
}

// ---- rules -----------------------------------------------------------------
// Value of a `directive: value` line, or '' when the line is not that directive.
function directive(line, names) {
  const m = /^\s*(?:[-*]\s*)?([a-z][a-z0-9 _-]{1,30})\s*:(.*)$/i.exec(line);
  if (!m) return null;
  const key = m[1].trim().toLowerCase().replace(/[ _]+/g, '-');
  return names.includes(key) ? m[2] : null;
}
const tokens = (s) => String(s).split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

export function parseRules(text) {
  const rules = {
    hosts: [], cidrs: [], ports: [], denyHosts: [], denyPaths: [],
    autoSubdomains: true, declared: false,
  };
  const addHost = (raw) => {
    let h = String(raw).trim().replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '');
    h = h.replace(/:\d+$/, '');
    h = normHost(h).replace(/^\*\./, '*.');
    if (!h || h.includes('*') && !h.startsWith('*.')) return;
    if (!isIp(h) && !/^[a-z0-9*][a-z0-9.*-]*\.[a-z0-9-]+$/.test(h)) return;
    if (!rules.hosts.includes(h)) rules.hosts.push(h);
    rules.declared = true;
  };
  // One scope entry, whatever form it arrives in: `10.0.0.0/8`, `192.168.1.5`, `app.example.com`
  // or a full URL. A CIDR is kept as a CIDR; anything else loses its scheme, path and port.
  const addEntry = (raw) => {
    const s = String(raw).trim().replace(/^[a-z]+:\/\//i, '');
    const c = parseCidr(s.split(/[?#]/)[0]);
    if (c) {
      if (!rules.cidrs.some((x) => x.bytes.join() === c.bytes.join() && x.prefix === c.prefix)) rules.cidrs.push(c);
      rules.declared = true;
      return;
    }
    addHost(s);
  };
  for (const line of String(text || '').split('\n')) {
    if (!line.trim()) continue;
    let v;
    if ((v = directive(line, ['host', 'hosts', 'target', 'targets', 'in-scope', 'scope', 'allow-host', 'allow-hosts'])) != null) {
      for (const t of tokens(v)) addEntry(t);
      continue;
    }
    if ((v = directive(line, ['cidr', 'cidrs', 'range', 'ranges', 'net', 'subnet', 'network', 'allow-cidr'])) != null) {
      for (const t of tokens(v)) {
        const c = parseCidr(t);
        if (c) { rules.cidrs.push(c); rules.declared = true; }
      }
      continue;
    }
    if ((v = directive(line, ['port', 'ports', 'allow-port', 'allow-ports'])) != null) {
      for (const t of tokens(v)) {
        const n = Number(t.replace(/^\D+/, ''));
        if (Number.isInteger(n) && n > 0 && n < 65536 && !rules.ports.includes(n)) rules.ports.push(n);
      }
      continue;
    }
    if ((v = directive(line, ['deny-host', 'deny-hosts', 'denyhost', 'exit-host', 'exclude-host', 'exclude-hosts', 'out-of-scope', 'out-of-bounds'])) != null) {
      for (const t of tokens(v)) {
        const h = normHost(t.replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '').replace(/:\d+$/, ''));
        if (h && !rules.denyHosts.includes(h)) rules.denyHosts.push(h);
      }
      continue;
    }
    if ((v = directive(line, ['deny-path', 'deny-paths', 'deny-path-prefix', 'exclude-path', 'exclude-paths'])) != null) {
      for (const t of tokens(v)) if (!rules.denyPaths.includes(t)) rules.denyPaths.push(t);
      continue;
    }
    if (/^\s*(?:[-*]\s*)?(?:no[- ]subdomains|(?:no[- ]?)?auto[- ]subdomains\s*:?\s*(?:off|no|false|0))\s*:?\s*$/i.test(line)) {
      rules.autoSubdomains = false;
      continue;
    }
    // A URL anywhere turns on the host it names. Prose with no URL enforces no network at all,
    // otherwise every version number ("build 2.4.7") would read as a host.
    if (/https?:\/\//i.test(line)) for (const m of line.matchAll(HOST_RE)) addHost(m[1]);
    else {
      // A bare bullet that is a CIDR or a literal IP is a scope entry: `- 10.20.0.0/24` needs no
      // directive to be understood, and neither does a lone `192.168.1.5`.
      for (const t of tokens(line.replace(/^\s*[-*]\s*/, ''))) {
        const before = rules.cidrs.length + rules.hosts.length;
        addEntry(t);
        // Only entries that actually landed count; prose words are dropped inside addHost.
        if (rules.cidrs.length + rules.hosts.length === before) continue;
      }
    }
  }
  return rules;
}

// Auto-zones: the parent of each configured multi-label host. `app.staging.example.com` opens
// `*.staging.example.com`; a two-label host opens only itself.
function zonesOf(hosts, on) {
  const zones = [];
  if (!on) return zones;
  for (const h of hosts) {
    if (h.startsWith('*.')) {
      const z = h.slice(2);
      if (z && !zones.includes(z)) zones.push(z);
      continue;
    }
    if (isIp(h)) continue;
    const labels = h.split('.');
    const zone = labels.length <= 2 ? h : labels.slice(1).join('.');
    if (!zones.includes(zone)) zones.push(zone);
  }
  return zones;
}

function splitHostPort(tok) {
  const m = HOSTPORT_RE.exec(String(tok));
  if (!m) return { host: normHost(tok), port: null };
  return { host: normHost(m.groups.host), port: m.groups.port ? Number(m.groups.port) : null };
}

// ---- decisions -------------------------------------------------------------
// Kept deliberately tiny and boring: { allowed, reason }. The reason is what the model reads, so it
// names the boundary instead of saying "denied".
const OK = Object.freeze({ allowed: true, reason: 'in scope' });
const no = (reason) => ({ allowed: false, reason });

export class ScopeGuard {
  constructor(rules) {
    this.rules = rules;
    this.zones = zonesOf(rules.hosts, rules.autoSubdomains);
    this.enforced = rules.declared;
    this.hosts = rules.hosts.filter((h) => !h.startsWith('*.')).map((h) => h.toLowerCase());
  }

  why() {
    const bits = [];
    if (this.hosts.length) bits.push(`hosts ${this.hosts.join(', ')}`);
    if (this.rules.cidrs.length) bits.push(`${this.rules.cidrs.length} cidr(s)`);
    if (this.rules.ports.length) bits.push(`ports ${this.rules.ports.join(', ')}`);
    return bits.join('; ') || 'the declared scope';
  }

  hostAllowed(host) {
    const h = normHost(host);
    for (const d of this.rules.denyHosts) if (globMatch(h, d)) return no(`'${h}' is in deny-host (${d})`);
    // Operator infrastructure: loopback and the Docker host-gateway alias are how the target
    // reaches our payload server, so they are never out of scope even when the engagement is.
    if (OPERATOR_HOSTS(h)) return OK;
    if (!this.enforced) return OK;
    if (isIp(h)) {
      if (this.rules.cidrs.some((c) => inCidr(h, c))) return OK;
      if (this.rules.hosts.some((x) => x.toLowerCase() === h)) return OK;
      return no(`IP '${h}' is not inside an allowed cidr`);
    }
    for (const x of this.rules.hosts) {
      if (x.startsWith('*.')) {
        const z = x.slice(2).toLowerCase();
        if (h === z || h.endsWith(`.${z}`)) return OK;
      } else if (h === x.toLowerCase()) return OK;
    }
    for (const z of this.zones) if (h === z || h.endsWith(`.${z}`)) return OK;
    return no(`host '${h}' is not in the authorized scope (${this.why()})`);
  }

  portAllowed(host, port) {
    if (!this.rules.ports.length) return OK;
    const p = port == null ? null : Number(port);
    if (p != null && this.rules.ports.includes(p)) return OK;
    // The payload server stays reachable even when ports are pinned: the target has to fetch from
    // it for a blind hit to be provable.
    const h = normHost(host);
    if (p != null && PAYLOAD_PORTS.has(p) && (PAYLOAD_HOSTS.has(h) || h === 'localhost' || h === '::1' || /^127\./.test(h) || /^::ffff:127\./.test(h))) return OK;
    if (p == null) return OK;
    return no(`port ${p} on '${h}' is not in the allowed ports (${this.rules.ports.join(', ')})`);
  }

  checkHostPort(host, port = null) {
    const d = this.hostAllowed(host);
    if (!d.allowed) return d;
    return this.portAllowed(host, port);
  }

  checkUrl(raw) {
    let host = '';
    let port = null;
    let pathname = '/';
    const str = String(raw || '');
    const schemeless = !/^[a-z][a-z0-9+.-]*:\/\//i.test(str);
    try {
      const u = new URL(schemeless ? `http://${str}` : str);
      if (!/^https?:$/.test(u.protocol)) return OK;
      host = normHost(u.hostname);
      port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
      pathname = u.pathname || '/';
    } catch {
      const sp = splitHostPort(str);
      host = sp.host;
      port = sp.port;
    }
    if (!host) return no(`could not parse a host out of '${str}'`);
    const d = this.checkHostPort(host, port);
    if (!d.allowed) return d;
    for (const pat of this.rules.denyPaths) {
      if (globMatch(pathname, pat)) return no(`path '${pathname}' matches a deny-path rule ('${pat}')`);
    }
    return OK;
  }

  // Every host-looking token in a command, checked as a host:port. `binary` switches to the
  // URL/IP-only scan for script bodies.
  checkArgs(args, binary = '') {
    const re = SCRIPT_BINARIES.has(String(binary).toLowerCase()) ? URL_IP_RE : TOKEN_RE;
    for (const a of args) {
      for (const m of String(a).matchAll(re)) {
        let tok = m[0].replace(/[),;]+$/, '');
        if (!tok || tok.startsWith('-')) continue;
        const bare = tok.replace(/:\d+$/, '');
        if (FILE_EXT.test(bare)) continue;
        if (/^[a-z0-9-]+@[\d.^~<>=*]+$/i.test(tok)) continue; // npm pkg@version
        if (/\.(?:mjs|js)$/i.test(bare)) continue;
        let d;
        if (/:\/\//.test(tok)) d = this.checkUrl(tok);
        else { const sp = splitHostPort(tok); d = this.checkHostPort(sp.host, sp.port); }
        if (!d.allowed) return no(`argument carries an out-of-scope target '${tok}': ${d.reason}`);
      }
    }
    return OK;
  }
}

export function buildGuard(text) {
  return new ScopeGuard(parseRules(text));
}

// ---- writes -----------------------------------------------------------------
// True when a command would change target state rather than just read it. Deliberately narrow: a
// write verb AND a URL. A false negative only costs an unguarded mutation, a false positive stops
// work, so the patterns stick to forms that are unambiguous in curl and PowerShell.
const MUTATE_RE = /(?:^|[\s'"])-X\s*['"]?(?:POST|PUT|PATCH|DELETE)\b|(?:^|[\s'"])--data(?:-binary|-raw|-urlencode)?\b|(?:^|[\s'"])-(?:d|F|T)\s|(?:^|[\s'"])--form\b|(?:^|[\s'"])--upload-file\b|-(?:Method|method)\s+['"]?(?:Post|Put|Patch|Delete)\b|(?:^|[\s'"])-InFile\b/i;
export function isMutation(cmd) {
  const text = String(cmd || '');
  if (!/https?:\/\//i.test(text)) return false;
  return MUTATE_RE.test(text);
}

// ---- traffic discipline ----------------------------------------------------
// Three things the old code had none of: a per-target request budget, a rate limit per host so a
// sweep does not machine-gun a small box, and a per-host concurrency cap so six agents do not open
// thirty sockets to the same server.
export const REQ_BUDGET = Math.max(20, Number(process.env.SAFEAI_REQ_BUDGET) || 300);
const RATE_PER_SEC = Math.max(0.2, Number(process.env.SAFEAI_RATE) || 10);
const PER_HOST = Math.max(1, Number(process.env.SAFEAI_HOST_CONCURRENCY) || 6);
const MIN_GAP = RATE_PER_SEC > 0 ? 1000 / RATE_PER_SEC : 0;

const used = new Map();
const blocked = { count: 0, last: '' };
export function resetBudget(sid) {
  if (!sid) { used.clear(); return; }
  for (const k of used.keys()) if (k.startsWith(`${sid}:`)) used.delete(k);
}
export function budgetUse(key) {
  return used.get(key) || 0;
}
export async function budgetTake(key) {
  const n = (used.get(key) || 0) + 1;
  if (n > REQ_BUDGET) return { ok: false, used: REQ_BUDGET };
  used.set(key, n);
  return { ok: true, used: n };
}
export function budgetRelease(key) {
  used.set(key, Math.max(0, (used.get(key) || 0) - 1));
}

export class Traffic {
  constructor() {
    this.next = new Map();   // host -> earliest ms
    this.active = new Map(); // host -> in flight
    this.waiters = new Map(); // host -> queue of resolvers
  }

  async enter(host, signal) {
    const key = normHost(host) || '-';
    const now = Date.now();
    const at = Math.max(now, this.next.get(key) || 0);
    this.next.set(key, at + MIN_GAP);
    if (at > now) await sleep(at - now, signal);
    for (;;) {
      const n = this.active.get(key) || 0;
      if (n < PER_HOST) { this.active.set(key, n + 1); break; }
      await new Promise((res, rej) => {
        const q = this.waiters.get(key) || [];
        q.push(res);
        this.waiters.set(key, q);
        if (signal) signal.addEventListener('abort', () => rej(new Error('aborted')), { once: true });
      });
    }
    return () => {
      this.active.set(key, Math.max(0, (this.active.get(key) || 1) - 1));
      const q = this.waiters.get(key);
      if (q && q.length) q.shift()();
    };
  }
}

function sleep(ms, signal) {
  return new Promise((res, rej) => {
    const t = setTimeout(res, ms);
    if (signal) signal.addEventListener('abort', () => { clearTimeout(t); rej(new Error('aborted')); }, { once: true });
  });
}

export const traffic = new Traffic();

// ---- audit log -------------------------------------------------------------
// A short ring the UI can read: what was allowed, what was blocked and why. Only decisions made on
// a target-bearing call are recorded, so the log is not filled with list_dir noise.
const LOG = [];
export function audit(kind, name, target, decision) {
  if (kind === 'allow' && LOG.length && LOG[LOG.length - 1].kind === 'allow') {
    // Collapse runs of allows into a count instead of one row each.
    LOG[LOG.length - 1].n++;
    return;
  }
  LOG.push({ at: Date.now(), kind, name, target: String(target).slice(0, 160), why: decision.reason, n: 1 });
  if (decision.allowed === false) { blocked.count++; blocked.last = decision.reason; }
  if (LOG.length > 80) LOG.splice(0, LOG.length - 80);
}
export function auditTail(n = 12) {
  return LOG.slice(-n).map((r) => ({ ...r }));
}
export function blockedCount() {
  return { ...blocked };
}
