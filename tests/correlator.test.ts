import { describe, expect, it } from 'vitest';
import { CorrelationEngine } from '../src/correlator/engine.js';
import type { SecurityEvent } from '../src/types.js';

function makeEvent(overrides: Partial<SecurityEvent> = {}): SecurityEvent {
  return {
    id: `evt-${Math.random().toString(36).slice(2, 10)}`,
    timestamp: '2026-03-19T15:00:00.000Z',
    source: 'snort',
    signature: 'Generic Alert',
    protocol: 'TCP',
    srcIp: '198.51.100.50',
    srcPort: 50000,
    dstIp: '10.20.1.10',
    dstPort: 80,
    bytes: 128,
    action: 'ALERT',
    raw: 'raw-event',
    ...overrides,
  };
}

describe('correlator/engine', () => {
  it('detects PORT_SCAN when a source probes >= 5 distinct ports', () => {
    const engine = new CorrelationEngine();
    const ports = [21, 22, 80, 443, 3306, 8080];
    const events = ports.map((dstPort, idx) =>
      makeEvent({
        id: `scan-${idx}`,
        dstPort,
        signature: 'ET SCAN Port Probe',
      }),
    );

    const triggered = engine.ingestEvents(events);
    const scanIncident = triggered.find((i) => i.type === 'PORT_SCAN');
    expect(scanIncident).toBeDefined();
    expect(scanIncident?.severity).toBe('MEDIUM');
    expect(scanIncident?.mitre.tacticId).toBe('TA0043');
    expect(scanIncident?.mitre.techniqueId).toBe('T1046');
    expect(scanIncident?.playbook.status).toBe('PENDING_APPROVAL');
    expect(scanIncident?.playbook.autoExecuted).toBe(false);
  });

  it('detects SSH_BRUTE_FORCE when >= 5 SSH events originate from the same IP', () => {
    const engine = new CorrelationEngine();
    const events = Array.from({ length: 6 }, (_, idx) =>
      makeEvent({
        id: `ssh-${idx}`,
        dstPort: 22,
        signature: 'ET SSH Brute Force Attempt',
      }),
    );

    const triggered = engine.ingestEvents(events);
    const sshIncident = triggered.find((i) => i.type === 'SSH_BRUTE_FORCE');
    expect(sshIncident).toBeDefined();
    expect(sshIncident?.severity).toBe('HIGH');
    expect(sshIncident?.mitre.tacticId).toBe('TA0006');
    expect(sshIncident?.mitre.techniqueId).toBe('T1110');
  });

  it('detects DATA_EXFILTRATION when internal host transfers >= 5MB to external IP', () => {
    const engine = new CorrelationEngine();
    const events = [
      makeEvent({
        id: 'exfil-1',
        srcIp: '10.20.1.15',
        dstIp: '203.0.113.88',
        dstPort: 443,
        bytes: 3_000_000,
        signature: 'ET EXFIL Large Outbound Transfer',
      }),
      makeEvent({
        id: 'exfil-2',
        srcIp: '10.20.1.15',
        dstIp: '203.0.113.88',
        dstPort: 443,
        bytes: 2_500_000,
        signature: 'ET EXFIL Large Outbound Transfer',
      }),
    ];

    const triggered = engine.ingestEvents(events);
    const exfil = triggered.find((i) => i.type === 'DATA_EXFILTRATION');
    expect(exfil).toBeDefined();
    expect(exfil?.severity).toBe('CRITICAL');
    expect(exfil?.mitre.tacticId).toBe('TA0010');
    expect(exfil?.totalBytes).toBe(5_500_000);
  });

  it('detects DDOS_SPIKE when >= 20 events hit the same destination IP', () => {
    const engine = new CorrelationEngine();
    const events = Array.from({ length: 22 }, (_, idx) =>
      makeEvent({
        id: `ddos-${idx}`,
        srcIp: `198.51.100.${10 + idx}`,
        dstIp: '10.20.1.99',
        dstPort: 443,
        signature: 'ET DOS SYN Flood Spike',
      }),
    );

    const triggered = engine.ingestEvents(events);
    const ddos = triggered.find((i) => i.type === 'DDOS_SPIKE');
    expect(ddos).toBeDefined();
    expect(ddos?.severity).toBe('CRITICAL');
    expect(ddos?.mitre.tacticId).toBe('TA0040');
    expect(ddos?.mitre.techniqueId).toBe('T1498');
  });
});
