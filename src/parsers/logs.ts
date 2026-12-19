import crypto from 'node:crypto';
import type { Protocol, SecurityEvent } from '../types.js';

export interface ParseBatchResult {
  events: SecurityEvent[];
  failedLines: { lineNumber: number; raw: string; reason: string }[];
}

const SNORT_FAST_REGEX =
  /^(?<ts>\d{2}\/\d{2}(?:\/\d{4})?-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[\*\*\]\s+\[\d+:\d+:\d+\]\s+(?<sig>.+?)\s+\[\*\*\](?:\s+\[Classification:\s*(?<cls>[^\]]+)\])?(?:\s+\[Priority:\s*(?<prio>\d+)\])?\s+\{(?<proto>[A-Za-z0-9-]+)\}\s+(?<srcIp>\d{1,3}(?:\.\d{1,3}){3})(?::(?<srcPort>\d+))?\s+->\s+(?<dstIp>\d{1,3}(?:\.\d{1,3}){3})(?::(?<dstPort>\d+))?(?:.*?BYTES=(?<bytes>\d+))?/i;

const IPTABLES_REGEX =
  /^(?:(?<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?<host>\S+)\s+kernel:\s*(?:\[\s*[\d.]+\]\s*)?)?(?:\[(?<prefix>[^\]]+)\]\s*)?.*?\bIN=(?<inIface>\S*)\s+OUT=(?<outIface>\S*).*?\bSRC=(?<srcIp>\d{1,3}(?:\.\d{1,3}){3})\s+DST=(?<dstIp>\d{1,3}(?:\.\d{1,3}){3})(?:.*?\bLEN=(?<len>\d+))?.*?\bPROTO=(?<proto>[A-Za-z0-9]+)(?:.*?\bSPT=(?<srcPort>\d+))?(?:.*?\bDPT=(?<dstPort>\d+))?/i;

function normalizeProtocol(rawProto: string | undefined): Protocol {
  const upper = (rawProto ?? '').toUpperCase();
  if (upper === 'TCP') return 'TCP';
  if (upper === 'UDP') return 'UDP';
  if (upper === 'ICMP' || upper === 'ICMPV6') return 'ICMP';
  return 'OTHER';
}

function parseSnortTimestamp(rawTs: string): string {
  // Format: MM/DD-HH:MM:SS.uuuuuu or MM/DD/YYYY-HH:MM:SS.uuuuuu
  const nowYear = new Date().getUTCFullYear();
  const [datePart, timePart] = rawTs.split('-');
  if (!datePart || !timePart) return new Date().toISOString();

  const dateSegments = datePart.split('/');
  const month = Number(dateSegments[0]);
  const day = Number(dateSegments[1]);
  const year = dateSegments[2] ? Number(dateSegments[2]) : nowYear;
  const cleanTime = timePart.split('.')[0] ?? '00:00:00';
  const isoCandidate = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}T${cleanTime}Z`;
  const parsed = new Date(isoCandidate);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}

function parseSyslogTimestamp(rawTs: string | undefined): string {
  if (!rawTs) return new Date().toISOString();
  const nowYear = new Date().getUTCFullYear();
  const parsed = new Date(`${rawTs} ${nowYear} UTC`);
  return Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();
}

function detectIptablesAction(prefix: string | undefined, line: string): SecurityEvent['action'] {
  const combined = `${prefix ?? ''} ${line}`.toUpperCase();
  if (combined.includes('DROP')) return 'DROP';
  if (combined.includes('REJECT')) return 'REJECT';
  if (combined.includes('ACCEPT')) return 'ACCEPT';
  return 'LOG';
}

function tryParseSuricataJson(trimmed: string): SecurityEvent | null {
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    if (obj.event_type !== 'alert') return null;

    const alert = (obj.alert ?? {}) as Record<string, unknown>;
    const srcIp = typeof obj.src_ip === 'string' ? obj.src_ip : undefined;
    const dstIp = typeof obj.dest_ip === 'string' ? obj.dest_ip : undefined;
    const signature = typeof alert.signature === 'string' ? alert.signature : 'Suricata Alert';

    if (!srcIp || !dstIp) return null;

    const tsRaw = typeof obj.timestamp === 'string' ? obj.timestamp : undefined;
    const tsDate = tsRaw ? new Date(tsRaw) : new Date();
    const timestamp = Number.isNaN(tsDate.getTime()) ? new Date().toISOString() : tsDate.toISOString();

    const flow = (obj.flow ?? {}) as Record<string, unknown>;
    const bytesToServer = typeof flow.bytes_toserver === 'number' ? flow.bytes_toserver : 0;
    const bytesToClient = typeof flow.bytes_toclient === 'number' ? flow.bytes_toclient : 0;
    const explicitBytes = typeof obj.bytes === 'number' ? obj.bytes : bytesToServer + bytesToClient;

    return {
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp,
      source: 'suricata',
      signature,
      classification: typeof alert.category === 'string' ? alert.category : undefined,
      priority:
        typeof alert.severity === 'number' && alert.severity >= 1 && alert.severity <= 4
          ? alert.severity
          : 2,
      protocol: normalizeProtocol(typeof obj.proto === 'string' ? obj.proto : undefined),
      srcIp,
      srcPort: typeof obj.src_port === 'number' ? obj.src_port : undefined,
      dstIp,
      dstPort: typeof obj.dest_port === 'number' ? obj.dest_port : undefined,
      bytes: Math.max(0, Math.floor(explicitBytes)),
      action: alert.action === 'blocked' ? 'DROP' : 'ALERT',
      raw: trimmed,
    };
  } catch {
    return null;
  }
}

/**
 * Parses a single Snort/Suricata alert line (fast.log or EVE JSON) or iptables/netfilter firewall log line
 * into a normalized SecurityEvent. Returns null if the line does not match a known format.
 */
export function parseLogLine(line: string): SecurityEvent | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  // 1. Suricata EVE JSON alert
  const suricataEvent = tryParseSuricataJson(trimmed);
  if (suricataEvent) return suricataEvent;

  // 2. Snort / Suricata fast alert line
  const snortMatch = SNORT_FAST_REGEX.exec(trimmed);
  if (snortMatch?.groups) {
    const g = snortMatch.groups;
    const priorityNum = g.prio ? Number(g.prio) : 2;
    const clampedPrio = Math.min(4, Math.max(1, Number.isNaN(priorityNum) ? 2 : priorityNum));
    const isSuricata = g.sig?.toUpperCase().startsWith('ET ') || trimmed.toLowerCase().includes('suricata');

    return {
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: parseSnortTimestamp(g.ts ?? ''),
      source: isSuricata ? 'suricata' : 'snort',
      signature: (g.sig ?? 'IDS Alert').trim(),
      classification: g.cls?.trim(),
      priority: clampedPrio,
      protocol: normalizeProtocol(g.proto),
      srcIp: g.srcIp ?? '0.0.0.0',
      srcPort: g.srcPort ? Number(g.srcPort) : undefined,
      dstIp: g.dstIp ?? '0.0.0.0',
      dstPort: g.dstPort ? Number(g.dstPort) : undefined,
      bytes: g.bytes ? Number(g.bytes) : 0,
      action: 'ALERT',
      raw: trimmed,
    };
  }

  // 3. iptables / netfilter kernel log line
  const iptablesMatch = IPTABLES_REGEX.exec(trimmed);
  if (iptablesMatch?.groups) {
    const g = iptablesMatch.groups;
    const action = detectIptablesAction(g.prefix, trimmed);
    const prefixLabel = g.prefix?.trim() || `IPTABLES-${action}`;
    const dptLabel = g.dstPort ? ` DPT=${g.dstPort}` : '';

    return {
      id: `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: parseSyslogTimestamp(g.ts),
      source: 'iptables',
      signature: `${prefixLabel} ${normalizeProtocol(g.proto)}${dptLabel}`,
      classification: 'Firewall Filter Event',
      priority: action === 'DROP' || action === 'REJECT' ? 2 : 3,
      protocol: normalizeProtocol(g.proto),
      srcIp: g.srcIp ?? '0.0.0.0',
      srcPort: g.srcPort ? Number(g.srcPort) : undefined,
      dstIp: g.dstIp ?? '0.0.0.0',
      dstPort: g.dstPort ? Number(g.dstPort) : undefined,
      bytes: g.len ? Number(g.len) : 0,
      action,
      raw: trimmed,
    };
  }

  return null;
}

/**
 * Parses a batch of log lines, returning normalized events and any lines that failed to parse.
 */
export function parseLogBatch(lines: string[]): ParseBatchResult {
  const events: SecurityEvent[] = [];
  const failedLines: { lineNumber: number; raw: string; reason: string }[] = [];

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    const parsed = parseLogLine(trimmed);
    if (parsed) {
      events.push(parsed);
    } else {
      failedLines.push({
        lineNumber: index + 1,
        raw: trimmed,
        reason: 'Formato de log não reconhecido (esperado Snort/Suricata ou iptables).',
      });
    }
  });

  return { events, failedLines };
}
