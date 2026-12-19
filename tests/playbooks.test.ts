import { describe, expect, it } from 'vitest';
import { PlaybookAdvisor, PlaybookGateError, type IncidentSnapshot } from '../src/playbooks/advisor.js';

function makeSnapshot(): IncidentSnapshot {
  return {
    id: 'INC-TEST0001',
    type: 'SSH_BRUTE_FORCE',
    title: 'Força Bruta em SSH (SSH Brute Force)',
    severity: 'HIGH',
    mitre: {
      tacticId: 'TA0006',
      tacticName: 'Credential Access',
      techniqueId: 'T1110',
      techniqueName: 'Brute Force',
    },
    srcIp: '198.51.100.77',
    dstIps: ['10.20.1.15'],
    targetPorts: [22],
    eventCount: 7,
    totalBytes: 4200,
    firstSeen: '2026-03-19T15:00:00.000Z',
    lastSeen: '2026-03-19T15:00:10.000Z',
    eventIds: ['evt-1', 'evt-2'],
    sampleSignatures: ['ET SSH Brute Force on srv-app-01.internal user=root admin@empresa.local'],
  };
}

describe('playbooks/advisor (human-approval gate)', () => {
  it('generates playbooks strictly in PENDING_APPROVAL with dryRunOnly rules and masked context', () => {
    const advisor = new PlaybookAdvisor();
    const playbook = advisor.generatePlaybook(makeSnapshot());

    expect(playbook.status).toBe('PENDING_APPROVAL');
    expect(playbook.autoExecuted).toBe(false);
    expect(playbook.requiresHumanApproval).toBe(true);
    expect(playbook.rules.length).toBeGreaterThanOrEqual(2);
    expect(playbook.rules.every((r) => r.dryRunOnly === true)).toBe(true);
    expect(playbook.rules.some((r) => r.target === 'iptables')).toBe(true);
    expect(playbook.rules.some((r) => r.target === 'openflow')).toBe(true);

    // Masking verification before summary generation
    expect(playbook.summaryPtBr).not.toContain('srv-app-01.internal');
    expect(playbook.summaryPtBr).not.toContain('admin@empresa.local');
    expect(playbook.redactionCount).toBeGreaterThanOrEqual(3);
  });

  it('allows PENDING_APPROVAL -> APPROVED once and prevents double-approval or post-approval rejection', () => {
    const advisor = new PlaybookAdvisor();
    const initial = advisor.generatePlaybook(makeSnapshot());

    const approved = advisor.approve(initial, 'ana.peixoto', 'Validado no SOC para bloqueio.');
    expect(approved.status).toBe('APPROVED');
    expect(approved.autoExecuted).toBe(false);
    expect(approved.decidedBy).toBe('ana.peixoto');
    expect(approved.auditTrail).toHaveLength(2);

    expect(() => advisor.approve(approved, 'outro.op', 'Tentativa duplicada')).toThrow(
      PlaybookGateError,
    );
    expect(() => advisor.reject(approved, 'outro.op', 'Tentativa pós-aprovação')).toThrow(
      PlaybookGateError,
    );
  });

  it('allows PENDING_APPROVAL -> REJECTED with audit trail and rejects empty operator/reason', () => {
    const advisor = new PlaybookAdvisor();
    const initial = advisor.generatePlaybook(makeSnapshot());

    expect(() => advisor.reject(initial, '', 'Motivo válido')).toThrow(PlaybookGateError);
    expect(() => advisor.reject(initial, 'ana.soc', '')).toThrow(PlaybookGateError);

    const rejected = advisor.reject(initial, 'ana.soc', 'Falso positivo de teste autorizado.');
    expect(rejected.status).toBe('REJECTED');
    expect(rejected.autoExecuted).toBe(false);
    expect(rejected.auditTrail).toHaveLength(2);
    expect(rejected.auditTrail[1]?.action).toBe('REJECTED');
  });
});
