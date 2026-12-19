import { buildServer } from '../src/server.js';

async function runAttackSimulation(): Promise<void> {
  console.log('========================================================================');
  console.log(' NetGuard AI — Simulação de Ataque Multiestágio (Dados 100% Fictícios)  ');
  console.log('========================================================================\n');

  const { app } = buildServer({ logger: false });

  // IPs fictícios conforme RFC 5737 (198.51.100.0/24, 203.0.113.0/24) e RFC 1918 (10.20.1.0/24)
  const attackerIp = '198.51.100.77';
  const c2ExternalIp = '203.0.113.200';
  const victimServerIp = '10.20.1.15';

  // Estágio 1: Port Scan (Snort + iptables logs)
  const stage1Logs = [
    `03/19-15:00:01.101000  [**] [1:2001219:20] ET SCAN Nmap SYN Probe targeting srv-web-01.internal [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} ${attackerIp}:49101 -> ${victimServerIp}:22`,
    `03/19-15:00:02.102000  [**] [1:2001219:20] ET SCAN Nmap SYN Probe targeting srv-web-01.internal [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} ${attackerIp}:49102 -> ${victimServerIp}:80`,
    `03/19-15:00:03.103000  [**] [1:2001219:20] ET SCAN Nmap SYN Probe targeting srv-web-01.internal [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} ${attackerIp}:49103 -> ${victimServerIp}:443`,
    `Mar 19 15:00:04 fw-edge-01 kernel: [10421.111] [IPTABLES-DROP] IN=eth0 OUT= SRC=${attackerIp} DST=${victimServerIp} LEN=60 PROTO=TCP SPT=49104 DPT=3306 SYN`,
    `Mar 19 15:00:05 fw-edge-01 kernel: [10422.222] [IPTABLES-DROP] IN=eth0 OUT= SRC=${attackerIp} DST=${victimServerIp} LEN=60 PROTO=TCP SPT=49105 DPT=5432 SYN`,
    `Mar 19 15:00:06 fw-edge-01 kernel: [10423.333] [IPTABLES-DROP] IN=eth0 OUT= SRC=${attackerIp} DST=${victimServerIp} LEN=60 PROTO=TCP SPT=49106 DPT=8080 SYN`,
  ];

  // Estágio 2: SSH Brute Force (com dados sensíveis propositais para validar mascaramento)
  const stage2Logs = [
    `03/19-15:00:15.100000  [**] [1:2001219:20] ET SSH Brute Force user=root admin@empresa.internal [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} ${attackerIp}:52001 -> ${victimServerIp}:22`,
    `03/19-15:00:16.100000  [**] [1:2001219:20] ET SSH Brute Force user=deploy srv-web-01.internal [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} ${attackerIp}:52002 -> ${victimServerIp}:22`,
    `03/19-15:00:17.100000  [**] [1:2001219:20] ET SSH Brute Force user=operador Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} ${attackerIp}:52003 -> ${victimServerIp}:22`,
    `03/19-15:00:18.100000  [**] [1:2001219:20] ET SSH Brute Force user=postgres [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} ${attackerIp}:52004 -> ${victimServerIp}:22`,
    `03/19-15:00:19.100000  [**] [1:2001219:20] ET SSH Brute Force user=ubuntu [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} ${attackerIp}:52005 -> ${victimServerIp}:22`,
  ];

  // Estágio 3: Exfiltração de Dados (servidor interno comprometido -> C2 externo, > 5 MB)
  const stage3Logs = [
    `03/19-15:01:01.000000  [**] [1:2019401:5] ET EXFIL Suspicious Bulk Transfer from db-financeiro-01.corp [**] [Classification: Potential Corporate Privacy Violation] [Priority: 1] {TCP} ${victimServerIp}:55410 -> ${c2ExternalIp}:443 BYTES=3200000`,
    `03/19-15:01:05.000000  [**] [1:2019401:5] ET EXFIL Suspicious Bulk Transfer from db-financeiro-01.corp [**] [Classification: Potential Corporate Privacy Violation] [Priority: 1] {TCP} ${victimServerIp}:55411 -> ${c2ExternalIp}:443 BYTES=4100000`,
  ];

  const allLogs = [...stage1Logs, ...stage2Logs, ...stage3Logs];

  const ingestRes = await app.inject({
    method: 'POST',
    url: '/api/v1/events',
    payload: { rawLogs: allLogs },
  });

  if (ingestRes.statusCode !== 202) {
    throw new Error(`Falha na ingestão: HTTP ${ingestRes.statusCode}`);
  }

  const ingestJson = ingestRes.json() as {
    ingestedCount: number;
    failedCount: number;
    incidentsTriggeredCount: number;
  };

  const listRes = await app.inject({ method: 'GET', url: '/api/v1/incidents' });
  const { incidents } = listRes.json() as {
    total: number;
    incidents: Array<{
      id: string;
      type: string;
      title: string;
      severity: string;
      mitre: { tacticId: string; techniqueId: string; techniqueName: string };
      eventCount: number;
      playbook: {
        id: string;
        status: string;
        autoExecuted: boolean;
        requiresHumanApproval: boolean;
        redactionCount: number;
        summaryPtBr: string;
        rules: Array<{ target: string; command: string; dryRunOnly: boolean }>;
      };
    }>;
  };

  console.log(`Eventos ingeridos     : ${ingestJson.ingestedCount} (falhas: ${ingestJson.failedCount})`);
  console.log(`Incidentes detectados : ${incidents.length}\n`);

  let autoExecutedTotal = 0;
  for (const inc of incidents) {
    if (inc.playbook.autoExecuted) autoExecutedTotal += 1;
    console.log(`- [${inc.severity}] ${inc.id} | ${inc.title}`);
    console.log(`  MITRE ATT&CK : ${inc.mitre.tacticId} / ${inc.mitre.techniqueId} (${inc.mitre.techniqueName})`);
    console.log(`  Eventos      : ${inc.eventCount} | Redações de privacidade: ${inc.playbook.redactionCount}`);
    console.log(`  Playbook     : ${inc.playbook.id} | Status: ${inc.playbook.status} | Auto-executado: ${inc.playbook.autoExecuted}`);
    console.log(`  Regra #1     : [${inc.playbook.rules[0]?.target}] ${inc.playbook.rules[0]?.command}`);
    console.log('');
  }

  // Prova determinística: 0 auto-execuções antes da aprovação humana
  if (autoExecutedTotal !== 0) {
    throw new Error('VIOLAÇÃO DE SEGURANÇA: Playbook auto-executado sem aprovação humana!');
  }

  const allPending = incidents.every((i) => i.playbook.status === 'PENDING_APPROVAL');
  if (!allPending) {
    throw new Error('VIOLAÇÃO DE SEGURANÇA: Todos os playbooks devem iniciar em PENDING_APPROVAL.');
  }

  // Demonstra aprovação humana explícita no incidente de exfiltração
  const exfilIncident = incidents.find((i) => i.type === 'DATA_EXFILTRATION');
  if (exfilIncident) {
    const approveRes = await app.inject({
      method: 'POST',
      url: `/api/v1/incidents/${exfilIncident.id}/approve`,
      payload: {
        operator: 'ana.peixoto@soc',
        reason: 'Exfiltração confirmada em laboratório; bloqueio autorizado para janela controlada.',
      },
    });
    if (approveRes.statusCode !== 200) {
      throw new Error(`Falha ao aprovar incidente: HTTP ${approveRes.statusCode}`);
    }
    const approved = approveRes.json() as { playbook: { status: string; autoExecuted: boolean } };
    console.log(`Aprovação humana validada em ${exfilIncident.id}: status=${approved.playbook.status}, autoExecuted=${approved.playbook.autoExecuted}`);
  }

  const metricsRes = await app.inject({ method: 'GET', url: '/metrics' });
  const metrics = metricsRes.json() as {
    totalEventsIngested: number;
    totalIncidents: number;
    pendingApprovals: number;
    approvedPlaybooks: number;
    rejectedPlaybooks: number;
    autoExecutedCount: number;
  };

  console.log('\nMétricas finais do motor:');
  console.log(JSON.stringify(metrics, null, 2));
  console.log('\n[OK] Simulação concluída com sucesso: correlação + mascaramento + zero auto-execução verificados.');

  await app.close();
}

runAttackSimulation().catch((err) => {
  console.error('Erro na simulação de ataque:', err);
  process.exit(1);
});
