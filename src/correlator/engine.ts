import crypto from 'node:crypto';
import { PlaybookAdvisor, PlaybookGateError } from '../playbooks/advisor.js';
import type { Incident, IncidentType, MitreMapping, SecurityEvent, Severity } from '../types.js';

export interface CorrelationConfig {
  windowSeconds: number;
  portScanDistinctPorts: number;
  sshBruteForceThreshold: number;
  exfiltrationBytesThreshold: number;
  ddosEventThreshold: number;
}

export const DEFAULT_CORRELATION_CONFIG: CorrelationConfig = {
  windowSeconds: 300,
  portScanDistinctPorts: 5,
  sshBruteForceThreshold: 5,
  exfiltrationBytesThreshold: 5_000_000,
  ddosEventThreshold: 20,
};

const MITRE_MAP: Record<IncidentType, MitreMapping> = {
  PORT_SCAN: {
    tacticId: 'TA0043',
    tacticName: 'Reconnaissance',
    techniqueId: 'T1046',
    techniqueName: 'Network Service Discovery',
  },
  SSH_BRUTE_FORCE: {
    tacticId: 'TA0006',
    tacticName: 'Credential Access',
    techniqueId: 'T1110',
    techniqueName: 'Brute Force',
  },
  DATA_EXFILTRATION: {
    tacticId: 'TA0010',
    tacticName: 'Exfiltration',
    techniqueId: 'T1041',
    techniqueName: 'Exfiltration Over C2 Channel',
  },
  DDOS_SPIKE: {
    tacticId: 'TA0040',
    tacticName: 'Impact',
    techniqueId: 'T1498',
    techniqueName: 'Network Denial of Service',
  },
};

const INCIDENT_TITLES: Record<IncidentType, string> = {
  PORT_SCAN: 'Varredura de Portas (Port Scan)',
  SSH_BRUTE_FORCE: 'Força Bruta em SSH (SSH Brute Force)',
  DATA_EXFILTRATION: 'Suspeita de Exfiltração de Dados',
  DDOS_SPIKE: 'Pico de Negação de Serviço (DDoS Spike)',
};

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
  );
}

export interface EngineMetrics {
  totalEventsIngested: number;
  totalIncidents: number;
  pendingApprovals: number;
  approvedPlaybooks: number;
  rejectedPlaybooks: number;
  autoExecutedCount: 0;
  incidentsByType: Record<IncidentType, number>;
  incidentsBySeverity: Record<Severity, number>;
}

export class CorrelationEngine {
  private readonly config: CorrelationConfig;
  private readonly advisor: PlaybookAdvisor;
  private readonly events: SecurityEvent[] = [];
  private readonly incidents = new Map<string, Incident>();
  private readonly correlationIndex = new Map<string, string>(); // key -> incidentId

  constructor(config: Partial<CorrelationConfig> = {}, advisor = new PlaybookAdvisor()) {
    this.config = { ...DEFAULT_CORRELATION_CONFIG, ...config };
    this.advisor = advisor;
  }

  public ingestEvents(newEvents: SecurityEvent[]): Incident[] {
    const affectedIncidents = new Map<string, Incident>();

    for (const evt of newEvents) {
      this.events.push(evt);
      const triggered = this.evaluateCorrelations(evt);
      for (const inc of triggered) {
        affectedIncidents.set(inc.id, inc);
      }
    }

    return Array.from(affectedIncidents.values());
  }

  public listIncidents(): Incident[] {
    return Array.from(this.incidents.values()).sort((a, b) =>
      b.lastSeen.localeCompare(a.lastSeen),
    );
  }

  public getIncident(id: string): Incident | undefined {
    return this.incidents.get(id);
  }

  public approveIncident(id: string, operator: string, reason: string): Incident {
    const incident = this.incidents.get(id);
    if (!incident) {
      throw new PlaybookGateError(`Incidente ${id} não encontrado.`, 404);
    }
    const updatedPlaybook = this.advisor.approve(incident.playbook, operator, reason);
    const updated: Incident = { ...incident, playbook: updatedPlaybook };
    this.incidents.set(id, updated);
    return updated;
  }

  public rejectIncident(id: string, operator: string, reason: string): Incident {
    const incident = this.incidents.get(id);
    if (!incident) {
      throw new PlaybookGateError(`Incidente ${id} não encontrado.`, 404);
    }
    const updatedPlaybook = this.advisor.reject(incident.playbook, operator, reason);
    const updated: Incident = { ...incident, playbook: updatedPlaybook };
    this.incidents.set(id, updated);
    return updated;
  }

  public getMetrics(): EngineMetrics {
    const incidents = Array.from(this.incidents.values());
    const incidentsByType: Record<IncidentType, number> = {
      PORT_SCAN: 0,
      SSH_BRUTE_FORCE: 0,
      DATA_EXFILTRATION: 0,
      DDOS_SPIKE: 0,
    };
    const incidentsBySeverity: Record<Severity, number> = {
      LOW: 0,
      MEDIUM: 0,
      HIGH: 0,
      CRITICAL: 0,
    };

    let pendingApprovals = 0;
    let approvedPlaybooks = 0;
    let rejectedPlaybooks = 0;

    for (const inc of incidents) {
      incidentsByType[inc.type] += 1;
      incidentsBySeverity[inc.severity] += 1;
      if (inc.playbook.status === 'PENDING_APPROVAL') pendingApprovals += 1;
      if (inc.playbook.status === 'APPROVED') approvedPlaybooks += 1;
      if (inc.playbook.status === 'REJECTED') rejectedPlaybooks += 1;
    }

    return {
      totalEventsIngested: this.events.length,
      totalIncidents: incidents.length,
      pendingApprovals,
      approvedPlaybooks,
      rejectedPlaybooks,
      autoExecutedCount: 0,
      incidentsByType,
      incidentsBySeverity,
    };
  }

  private getWindowEvents(referenceTs: string): SecurityEvent[] {
    const refMs = new Date(referenceTs).getTime();
    const minMs = refMs - this.config.windowSeconds * 1000;
    return this.events.filter((e) => {
      const t = new Date(e.timestamp).getTime();
      return t >= minMs && t <= refMs + 60_000;
    });
  }

  private evaluateCorrelations(evt: SecurityEvent): Incident[] {
    const windowEvents = this.getWindowEvents(evt.timestamp);
    const triggered: Incident[] = [];

    // 1. PORT_SCAN: same srcIp hitting >= N distinct destination ports OR >= 3 explicit scan alerts
    const fromSrc = windowEvents.filter((e) => e.srcIp === evt.srcIp);
    const distinctPorts = new Set(
      fromSrc.map((e) => e.dstPort).filter((p): p is number => typeof p === 'number' && p > 0),
    );
    const scanSigEvents = fromSrc.filter((e) => /scan|nmap|recon/i.test(e.signature));
    if (
      distinctPorts.size >= this.config.portScanDistinctPorts ||
      scanSigEvents.length >= 3
    ) {
      const severity: Severity = distinctPorts.size >= 10 ? 'HIGH' : 'MEDIUM';
      triggered.push(
        this.upsertIncident('PORT_SCAN', `PORT_SCAN:${evt.srcIp}`, fromSrc, severity),
      );
    }

    // 2. SSH_BRUTE_FORCE: same srcIp targeting port 22 or SSH brute-force signatures
    const sshEvents = fromSrc.filter(
      (e) => e.dstPort === 22 || /ssh|brute\s*force|failed password/i.test(e.signature),
    );
    if (sshEvents.length >= this.config.sshBruteForceThreshold) {
      const severity: Severity = sshEvents.length >= 15 ? 'CRITICAL' : 'HIGH';
      triggered.push(
        this.upsertIncident('SSH_BRUTE_FORCE', `SSH_BRUTE_FORCE:${evt.srcIp}`, sshEvents, severity),
      );
    }

    // 3. DATA_EXFILTRATION: high outbound volume from internal IP to external IP or explicit exfil signature
    const outboundPairEvents = windowEvents.filter(
      (e) => e.srcIp === evt.srcIp && e.dstIp === evt.dstIp,
    );
    const totalPairBytes = outboundPairEvents.reduce((acc, e) => acc + e.bytes, 0);
    const hasExfilSig = outboundPairEvents.some((e) => /exfil|data\s*leak|bulk\s*transfer/i.test(e.signature));
    const isInternalToExternal = isPrivateIp(evt.srcIp) && !isPrivateIp(evt.dstIp);

    if (
      (isInternalToExternal && totalPairBytes >= this.config.exfiltrationBytesThreshold) ||
      (hasExfilSig && totalPairBytes >= 1_000_000)
    ) {
      triggered.push(
        this.upsertIncident(
          'DATA_EXFILTRATION',
          `DATA_EXFILTRATION:${evt.srcIp}->${evt.dstIp}`,
          outboundPairEvents,
          'CRITICAL',
        ),
      );
    }

    // 4. DDOS_SPIKE: high volume of events targeting the same dstIp
    const toDst = windowEvents.filter((e) => e.dstIp === evt.dstIp);
    const floodEvents = toDst.filter((e) => /ddos|dos|flood|syn\s*flood/i.test(e.signature));
    if (toDst.length >= this.config.ddosEventThreshold || floodEvents.length >= 10) {
      triggered.push(
        this.upsertIncident('DDOS_SPIKE', `DDOS_SPIKE:${evt.dstIp}`, toDst, 'CRITICAL'),
      );
    }

    return triggered;
  }

  private upsertIncident(
    type: IncidentType,
    correlationKey: string,
    matchedEvents: SecurityEvent[],
    severity: Severity,
  ): Incident {
    const sorted = [...matchedEvents].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const first = sorted[0]!;
    const last = sorted[sorted.length - 1]!;

    const dstIps = Array.from(new Set(sorted.map((e) => e.dstIp)));
    const targetPorts = Array.from(
      new Set(sorted.map((e) => e.dstPort).filter((p): p is number => typeof p === 'number')),
    ).sort((a, b) => a - b);
    const totalBytes = sorted.reduce((acc, e) => acc + e.bytes, 0);
    const sampleSignatures = Array.from(new Set(sorted.map((e) => e.signature))).slice(0, 5);

    const existingId = this.correlationIndex.get(correlationKey);
    if (existingId) {
      const existing = this.incidents.get(existingId);
      if (existing) {
        const mergedEventIds = Array.from(new Set([...existing.eventIds, ...sorted.map((e) => e.id)]));
        const snapshot = {
          ...existing,
          severity,
          dstIps: Array.from(new Set([...existing.dstIps, ...dstIps])),
          targetPorts: Array.from(new Set([...existing.targetPorts, ...targetPorts])).sort(
            (a, b) => a - b,
          ),
          eventCount: mergedEventIds.length,
          totalBytes: Math.max(existing.totalBytes, totalBytes),
          lastSeen: last.timestamp > existing.lastSeen ? last.timestamp : existing.lastSeen,
          eventIds: mergedEventIds,
          sampleSignatures: Array.from(new Set([...existing.sampleSignatures, ...sampleSignatures])).slice(
            0,
            5,
          ),
        };
        const refreshedPlaybook = this.advisor.refreshPlaybook(existing.playbook, snapshot);
        const updated: Incident = { ...snapshot, playbook: refreshedPlaybook };
        this.incidents.set(existingId, updated);
        return updated;
      }
    }

    const id = `INC-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const snapshot = {
      id,
      type,
      title: INCIDENT_TITLES[type],
      severity,
      mitre: MITRE_MAP[type],
      srcIp: first.srcIp,
      dstIps,
      targetPorts,
      eventCount: sorted.length,
      totalBytes,
      firstSeen: first.timestamp,
      lastSeen: last.timestamp,
      eventIds: sorted.map((e) => e.id),
      sampleSignatures,
    };

    const playbook = this.advisor.generatePlaybook(snapshot);
    const incident: Incident = { ...snapshot, playbook };

    this.incidents.set(id, incident);
    this.correlationIndex.set(correlationKey, id);
    return incident;
  }
}
