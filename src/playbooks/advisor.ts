import crypto from 'node:crypto';
import { maskSensitiveData } from '../security/masking.js';
import type { Incident, Playbook, RemediationRule } from '../types.js';

export type IncidentSnapshot = Omit<Incident, 'playbook'>;

export class PlaybookGateError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode = 409) {
    super(message);
    this.name = 'PlaybookGateError';
    this.statusCode = statusCode;
  }
}

function buildRemediationRules(incident: IncidentSnapshot): RemediationRule[] {
  const primaryDst = incident.dstIps[0] ?? '0.0.0.0/0';

  switch (incident.type) {
    case 'PORT_SCAN':
      return [
        {
          target: 'iptables',
          command: `iptables -I INPUT 1 -s ${incident.srcIp} -m comment --comment "NetGuard-${incident.id}" -j DROP`,
          description: `Bloquear temporariamente o IP de origem ${incident.srcIp} após varredura de ${incident.targetPorts.length} portas.`,
          dryRunOnly: true,
        },
        {
          target: 'openflow',
          command: `ovs-ofctl add-flow br0 "priority=500,ip,nw_src=${incident.srcIp},hard_timeout=1800,actions=drop"`,
          description: `Inserir regra OpenFlow com hard_timeout de 30 minutos descartando pacotes de ${incident.srcIp}.`,
          dryRunOnly: true,
        },
      ];

    case 'SSH_BRUTE_FORCE':
      return [
        {
          target: 'iptables',
          command: `iptables -I INPUT 1 -p tcp --dport 22 -s ${incident.srcIp} -m comment --comment "NetGuard-${incident.id}" -j DROP`,
          description: `Bloquear acesso SSH (porta 22/TCP) originado de ${incident.srcIp} após ${incident.eventCount} tentativas.`,
          dryRunOnly: true,
        },
        {
          target: 'iptables',
          command: `iptables -A INPUT -p tcp --dport 22 -m state --state NEW -m recent --update --seconds 60 --hitcount 5 -j DROP`,
          description: 'Aplicar rate-limiting defensivo para novas conexões SSH na interface de borda.',
          dryRunOnly: true,
        },
        {
          target: 'openflow',
          command: `ovs-ofctl add-flow br0 "priority=600,tcp,nw_src=${incident.srcIp},tp_dst=22,hard_timeout=3600,actions=drop"`,
          description: `Descartar tráfego TCP/22 proveniente de ${incident.srcIp} no switch SDN por 1 hora.`,
          dryRunOnly: true,
        },
      ];

    case 'DATA_EXFILTRATION':
      return [
        {
          target: 'iptables',
          command: `iptables -I FORWARD 1 -s ${incident.srcIp} -d ${primaryDst} -m comment --comment "NetGuard-${incident.id}" -j DROP`,
          description: `Interromper fluxo de saída entre ${incident.srcIp} e o destino suspeito ${primaryDst} (${(incident.totalBytes / 1_000_000).toFixed(2)} MB transferidos).`,
          dryRunOnly: true,
        },
        {
          target: 'openflow',
          command: `ovs-ofctl add-flow br0 "priority=700,ip,nw_src=${incident.srcIp},nw_dst=${primaryDst},actions=drop"`,
          description: `Isolar imediatamente o fluxo de exfiltração de ${incident.srcIp} para ${primaryDst} no plano de dados OpenFlow.`,
          dryRunOnly: true,
        },
      ];

    case 'DDOS_SPIKE':
      return [
        {
          target: 'iptables',
          command: `iptables -I FORWARD 1 -d ${primaryDst} -m limit --limit 50/sec --limit-burst 100 -j ACCEPT && iptables -I FORWARD 2 -d ${primaryDst} -j DROP`,
          description: `Aplicar mitigação de taxa (rate-limit) protegendo o alvo ${primaryDst} contra pico de ${incident.eventCount} eventos.`,
          dryRunOnly: true,
        },
        {
          target: 'openflow',
          command: `ovs-ofctl add-flow br0 "priority=650,ip,nw_src=${incident.srcIp},nw_dst=${primaryDst},hard_timeout=900,actions=drop"`,
          description: `Descartar fluxo anômalo de ${incident.srcIp} direcionado a ${primaryDst} por 15 minutos.`,
          dryRunOnly: true,
        },
      ];
  }
}

function buildExecutiveSummaryPtBr(incident: IncidentSnapshot, maskedSignatures: string): string {
  const mb = (incident.totalBytes / 1_000_000).toFixed(2);
  const portsText =
    incident.targetPorts.length > 0 ? incident.targetPorts.slice(0, 8).join(', ') : 'não especificadas';

  return [
    `[Triagem NetGuard AI] Incidente ${incident.id} classificado como ${incident.title} (severidade ${incident.severity}).`,
    `Mapeamento MITRE ATT&CK: ${incident.mitre.tacticId} (${incident.mitre.tacticName}) / ${incident.mitre.techniqueId} (${incident.mitre.techniqueName}).`,
    `Origem: ${incident.srcIp} -> Destino(s): ${incident.dstIps.join(', ')} | Portas: ${portsText} | Eventos correlacionados: ${incident.eventCount} | Volume: ${mb} MB.`,
    `Evidências sanitizadas: ${maskedSignatures}.`,
    'Ação recomendada pronta em modo DRY-RUN: NENHUMA regra de firewall foi aplicada automaticamente. Aguardando aprovação humana explícita.',
  ].join(' ');
}

export class PlaybookAdvisor {
  /**
   * Generates a remediation playbook with masked context and strict PENDING_APPROVAL gate.
   * Firewall/SDN rules are NEVER auto-executed.
   */
  public generatePlaybook(incident: IncidentSnapshot): Playbook {
    const rawContext = incident.sampleSignatures.join(' | ');
    const { masked, redactions } = maskSensitiveData(rawContext);
    const now = new Date().toISOString();

    return {
      id: `pbk-${crypto.randomUUID().slice(0, 8)}`,
      incidentId: incident.id,
      status: 'PENDING_APPROVAL',
      autoExecuted: false,
      requiresHumanApproval: true,
      summaryPtBr: buildExecutiveSummaryPtBr(incident, masked),
      maskedContext: masked,
      redactionCount: redactions.total,
      rules: buildRemediationRules(incident),
      createdAt: now,
      updatedAt: now,
      auditTrail: [
        {
          timestamp: now,
          action: 'CREATED',
          operator: 'netguard-ai-advisor',
          reason: 'Playbook gerado em modo seguro (PENDING_APPROVAL). Execução automática desabilitada por design.',
        },
      ],
    };
  }

  /**
   * Updates an existing playbook's summary and rules when new correlated events arrive,
   * while strictly preserving its human-approval state and audit trail.
   */
  public refreshPlaybook(existing: Playbook, incident: IncidentSnapshot): Playbook {
    const rawContext = incident.sampleSignatures.join(' | ');
    const { masked, redactions } = maskSensitiveData(rawContext);

    return {
      ...existing,
      autoExecuted: false,
      requiresHumanApproval: true,
      summaryPtBr: buildExecutiveSummaryPtBr(incident, masked),
      maskedContext: masked,
      redactionCount: redactions.total,
      rules: buildRemediationRules(incident),
      updatedAt: new Date().toISOString(),
    };
  }

  /**
   * Deterministic human-approval gate: transitions PENDING_APPROVAL -> APPROVED.
   */
  public approve(playbook: Playbook, operator: string, reason: string): Playbook {
    const cleanOperator = operator.trim();
    const cleanReason = reason.trim();
    if (!cleanOperator || !cleanReason) {
      throw new PlaybookGateError('Operador e justificativa são obrigatórios para aprovação.', 400);
    }
    if (playbook.status !== 'PENDING_APPROVAL') {
      throw new PlaybookGateError(
        `Playbook ${playbook.id} já foi finalizado com status ${playbook.status}.`,
        409,
      );
    }

    const now = new Date().toISOString();
    const maskedReason = maskSensitiveData(cleanReason).masked;

    return {
      ...playbook,
      status: 'APPROVED',
      autoExecuted: false,
      requiresHumanApproval: true,
      decidedBy: cleanOperator,
      decisionReason: maskedReason,
      updatedAt: now,
      auditTrail: [
        ...playbook.auditTrail,
        {
          timestamp: now,
          action: 'APPROVED',
          operator: cleanOperator,
          reason: maskedReason,
        },
      ],
    };
  }

  /**
   * Deterministic human-rejection gate: transitions PENDING_APPROVAL -> REJECTED.
   */
  public reject(playbook: Playbook, operator: string, reason: string): Playbook {
    const cleanOperator = operator.trim();
    const cleanReason = reason.trim();
    if (!cleanOperator || !cleanReason) {
      throw new PlaybookGateError('Operador e justificativa são obrigatórios para rejeição.', 400);
    }
    if (playbook.status !== 'PENDING_APPROVAL') {
      throw new PlaybookGateError(
        `Playbook ${playbook.id} já foi finalizado com status ${playbook.status}.`,
        409,
      );
    }

    const now = new Date().toISOString();
    const maskedReason = maskSensitiveData(cleanReason).masked;

    return {
      ...playbook,
      status: 'REJECTED',
      autoExecuted: false,
      requiresHumanApproval: true,
      decidedBy: cleanOperator,
      decisionReason: maskedReason,
      updatedAt: now,
      auditTrail: [
        ...playbook.auditTrail,
        {
          timestamp: now,
          action: 'REJECTED',
          operator: cleanOperator,
          reason: maskedReason,
        },
      ],
    };
  }
}
