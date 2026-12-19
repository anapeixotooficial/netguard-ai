import { z } from 'zod';

export const EventSourceSchema = z.enum(['snort', 'suricata', 'iptables', 'custom']);
export type EventSource = z.infer<typeof EventSourceSchema>;

export const ProtocolSchema = z.enum(['TCP', 'UDP', 'ICMP', 'OTHER']);
export type Protocol = z.infer<typeof ProtocolSchema>;

export const SeveritySchema = z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
export type Severity = z.infer<typeof SeveritySchema>;

export const IncidentTypeSchema = z.enum([
  'PORT_SCAN',
  'SSH_BRUTE_FORCE',
  'DATA_EXFILTRATION',
  'DDOS_SPIKE',
]);
export type IncidentType = z.infer<typeof IncidentTypeSchema>;

export const PlaybookStatusSchema = z.enum(['PENDING_APPROVAL', 'APPROVED', 'REJECTED']);
export type PlaybookStatus = z.infer<typeof PlaybookStatusSchema>;

export const SecurityEventSchema = z.object({
  id: z.string().min(1),
  timestamp: z.string().datetime(),
  source: EventSourceSchema,
  signature: z.string().min(1),
  classification: z.string().optional(),
  priority: z.number().int().min(1).max(4).optional(),
  protocol: ProtocolSchema,
  srcIp: z.string().min(3),
  srcPort: z.number().int().min(0).max(65535).optional(),
  dstIp: z.string().min(3),
  dstPort: z.number().int().min(0).max(65535).optional(),
  bytes: z.number().int().min(0).default(0),
  action: z.enum(['ALERT', 'DROP', 'REJECT', 'ACCEPT', 'LOG']).default('ALERT'),
  raw: z.string(),
});
export type SecurityEvent = z.infer<typeof SecurityEventSchema>;

export interface MitreMapping {
  tacticId: string;
  tacticName: string;
  techniqueId: string;
  techniqueName: string;
}

export interface RemediationRule {
  target: 'iptables' | 'openflow';
  command: string;
  description: string;
  dryRunOnly: true;
}

export interface ApprovalAuditEntry {
  timestamp: string;
  action: 'CREATED' | 'APPROVED' | 'REJECTED';
  operator: string;
  reason: string;
}

export interface Playbook {
  id: string;
  incidentId: string;
  status: PlaybookStatus;
  autoExecuted: false;
  requiresHumanApproval: true;
  summaryPtBr: string;
  maskedContext: string;
  redactionCount: number;
  rules: RemediationRule[];
  createdAt: string;
  updatedAt: string;
  decidedBy?: string;
  decisionReason?: string;
  auditTrail: ApprovalAuditEntry[];
}

export interface Incident {
  id: string;
  type: IncidentType;
  title: string;
  severity: Severity;
  mitre: MitreMapping;
  srcIp: string;
  dstIps: string[];
  targetPorts: number[];
  eventCount: number;
  totalBytes: number;
  firstSeen: string;
  lastSeen: string;
  eventIds: string[];
  sampleSignatures: string[];
  playbook: Playbook;
}

export const IngestPayloadSchema = z
  .object({
    rawLog: z.string().min(1).optional(),
    rawLogs: z.array(z.string().min(1)).optional(),
    events: z.array(SecurityEventSchema.partial({ id: true, timestamp: true, raw: true })).optional(),
  })
  .refine(
    (data) =>
      Boolean(data.rawLog) ||
      Boolean(data.rawLogs && data.rawLogs.length > 0) ||
      Boolean(data.events && data.events.length > 0),
    {
      message: 'Informe ao menos rawLog, rawLogs ou events para ingestão.',
    },
  );
export type IngestPayload = z.infer<typeof IngestPayloadSchema>;

export const DecisionPayloadSchema = z.object({
  operator: z.string().trim().min(2, 'Identificação do operador é obrigatória.'),
  reason: z.string().trim().min(5, 'Justificativa técnica é obrigatória (mínimo 5 caracteres).'),
});
export type DecisionPayload = z.infer<typeof DecisionPayloadSchema>;
