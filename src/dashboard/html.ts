export function renderDashboardHtml(): string {
  return `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetGuard AI — Triagem Inteligente de Alertas de Rede</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-dark: #0284c7;
      --green: #22c55e;
      --amber: #f59e0b;
      --red: #ef4444;
      --purple: #a855f7;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      background: linear-gradient(90deg, #0f172a, #1e293b);
      border-bottom: 1px solid var(--border);
      padding: 1.25rem 2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
    }
    header h1 {
      margin: 0;
      font-size: 1.4rem;
      color: var(--accent);
      letter-spacing: 0.02em;
    }
    header p {
      margin: 0.2rem 0 0;
      color: var(--muted);
      font-size: 0.9rem;
    }
    .badge-safe {
      background: rgba(34, 197, 94, 0.15);
      color: #86efac;
      border: 1px solid rgba(34, 197, 94, 0.4);
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      font-size: 0.82rem;
      font-weight: 600;
    }
    main {
      max-width: 1200px;
      margin: 0 auto;
      padding: 1.5rem 2rem 3rem;
    }
    .grid-metrics {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }
    .metric-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.2rem;
    }
    .metric-card .label {
      color: var(--muted);
      font-size: 0.8rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    .metric-card .value {
      font-size: 1.8rem;
      font-weight: 700;
      margin-top: 0.25rem;
      color: var(--text);
    }
    .toolbar {
      display: flex;
      gap: 0.75rem;
      flex-wrap: wrap;
      margin-bottom: 1.5rem;
    }
    button {
      background: var(--accent-dark);
      color: #fff;
      border: none;
      border-radius: 6px;
      padding: 0.55rem 1rem;
      font-size: 0.9rem;
      font-weight: 600;
      cursor: pointer;
    }
    button:hover { opacity: 0.92; }
    button.secondary { background: var(--surface-alt); border: 1px solid var(--border); }
    button.approve { background: #15803d; }
    button.reject { background: #b91c1c; }
    .incident-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.25rem;
      margin-bottom: 1rem;
    }
    .incident-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 0.5rem;
      margin-bottom: 0.75rem;
    }
    .pill {
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
    }
    .sev-CRITICAL { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid #ef4444; }
    .sev-HIGH { background: rgba(245, 158, 11, 0.2); color: #fcd34d; border: 1px solid #f59e0b; }
    .sev-MEDIUM { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; border: 1px solid #38bdf8; }
    .sev-LOW { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; border: 1px solid #64748b; }
    .st-PENDING_APPROVAL { background: rgba(245, 158, 11, 0.2); color: #fde68a; }
    .st-APPROVED { background: rgba(34, 197, 94, 0.2); color: #86efac; }
    .st-REJECTED { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
    .summary-box {
      background: var(--surface-alt);
      border-left: 3px solid var(--accent);
      padding: 0.75rem 1rem;
      border-radius: 6px;
      font-size: 0.9rem;
      margin: 0.75rem 0;
    }
    pre.rule-cmd {
      background: #020617;
      border: 1px solid var(--border);
      padding: 0.6rem 0.8rem;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 0.82rem;
      color: #7dd3fc;
      margin: 0.4rem 0;
    }
    .actions-row {
      display: flex;
      gap: 0.6rem;
      margin-top: 0.9rem;
      flex-wrap: wrap;
      align-items: center;
    }
    input.small-input {
      background: #020617;
      border: 1px solid var(--border);
      color: var(--text);
      padding: 0.45rem 0.65rem;
      border-radius: 6px;
      font-size: 0.85rem;
    }
    .empty-state {
      text-align: center;
      color: var(--muted);
      padding: 3rem 1rem;
      border: 1px dashed var(--border);
      border-radius: 10px;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>NetGuard AI — Painel de Triagem SOC</h1>
      <p>Correlação de alertas Snort/Suricata/iptables, mascaramento de dados e playbooks com aprovação humana.</p>
    </div>
    <span class="badge-safe">MODO SEGURO: ZERO AUTO-EXECUÇÃO (HUMAN-IN-THE-LOOP)</span>
  </header>

  <main>
    <section class="grid-metrics">
      <div class="metric-card"><div class="label">Eventos Ingeridos</div><div class="value" id="m-events">0</div></div>
      <div class="metric-card"><div class="label">Incidentes Correlacionados</div><div class="value" id="m-incidents">0</div></div>
      <div class="metric-card"><div class="label">Pendentes de Aprovação</div><div class="value" id="m-pending" style="color: var(--amber)">0</div></div>
      <div class="metric-card"><div class="label">Aprovados</div><div class="value" id="m-approved" style="color: var(--green)">0</div></div>
      <div class="metric-card"><div class="label">Rejeitados</div><div class="value" id="m-rejected" style="color: var(--red)">0</div></div>
      <div class="metric-card"><div class="label">Auto-Executados</div><div class="value" id="m-auto" style="color: var(--accent)">0</div></div>
    </section>

    <div class="toolbar">
      <button onclick="refreshAll()">Atualizar Painel</button>
      <button class="secondary" onclick="injectDemoAttack()">Simular Alertas de Teste (RFC 5737)</button>
    </div>

    <section id="incidents-list"></section>
  </main>

  <script>
    async function refreshAll() {
      const [metricsRes, incRes] = await Promise.all([
        fetch('/metrics'),
        fetch('/api/v1/incidents')
      ]);
      const metrics = await metricsRes.json();
      const incData = await incRes.json();

      document.getElementById('m-events').textContent = metrics.totalEventsIngested;
      document.getElementById('m-incidents').textContent = metrics.totalIncidents;
      document.getElementById('m-pending').textContent = metrics.pendingApprovals;
      document.getElementById('m-approved').textContent = metrics.approvedPlaybooks;
      document.getElementById('m-rejected').textContent = metrics.rejectedPlaybooks;
      document.getElementById('m-auto').textContent = metrics.autoExecutedCount;

      const listEl = document.getElementById('incidents-list');
      if (!incData.incidents || incData.incidents.length === 0) {
        listEl.innerHTML = '<div class="empty-state">Nenhum incidente correlacionado até o momento. Clique em "Simular Alertas de Teste" ou envie logs para <code>POST /api/v1/events</code>.</div>';
        return;
      }

      listEl.innerHTML = incData.incidents.map((inc) => {
        const rulesHtml = inc.playbook.rules.map((r) =>
          '<div><small style="color:#94a3b8">[' + r.target.toUpperCase() + ' - DRY-RUN] ' + r.description + '</small><pre class="rule-cmd">' + r.command + '</pre></div>'
        ).join('');

        const decisionHtml = inc.playbook.status === 'PENDING_APPROVAL'
          ? '<div class="actions-row">' +
              '<input class="small-input" id="op-' + inc.id + '" placeholder="Operador (ex.: ana.soc)" value="ana.peixoto" />' +
              '<input class="small-input" id="rs-' + inc.id + '" placeholder="Justificativa técnica" style="min-width:260px" value="Validado no SOC; autorizado para janela de bloqueio." />' +
              '<button class="approve" onclick="decide(\\'' + inc.id + '\\', \\'approve\\')">Aprovar Playbook</button>' +
              '<button class="reject" onclick="decide(\\'' + inc.id + '\\', \\'reject\\')">Rejeitar</button>' +
            '</div>'
          : '<div style="margin-top:0.7rem;color:#94a3b8;font-size:0.85rem">Decisão registrada por <strong>' + (inc.playbook.decidedBy || '-') + '</strong>: ' + (inc.playbook.decisionReason || '-') + '</div>';

        return '<article class="incident-card">' +
          '<div class="incident-header">' +
            '<div><strong>' + inc.id + '</strong> — ' + inc.title + '</div>' +
            '<div>' +
              '<span class="pill sev-' + inc.severity + '">' + inc.severity + '</span> ' +
              '<span class="pill st-' + inc.playbook.status + '">' + inc.playbook.status + '</span>' +
            '</div>' +
          '</div>' +
          '<div style="font-size:0.85rem;color:#cbd5e1">MITRE ATT&CK: <strong>' + inc.mitre.tacticId + ' / ' + inc.mitre.techniqueId + '</strong> (' + inc.mitre.techniqueName + ') | Origem: <code>' + inc.srcIp + '</code> | Eventos: ' + inc.eventCount + '</div>' +
          '<div class="summary-box">' + inc.playbook.summaryPtBr + '</div>' +
          rulesHtml +
          decisionHtml +
        '</article>';
      }).join('');
    }

    async function decide(id, action) {
      const operator = document.getElementById('op-' + id)?.value || 'operador.soc';
      const reason = document.getElementById('rs-' + id)?.value || 'Decisão via painel NetGuard AI.';
      const res = await fetch('/api/v1/incidents/' + encodeURIComponent(id) + '/' + action, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operator, reason })
      });
      if (!res.ok) {
        const err = await res.json();
        alert('Erro: ' + (err.error || res.statusText));
      }
      await refreshAll();
    }

    async function injectDemoAttack() {
      const sampleLogs = [
        '03/19-14:20:01.100000  [**] [1:2001219:20] ET SCAN Potential SSH Scan on srv-prod-01.internal [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:51001 -> 10.20.1.15:22',
        '03/19-14:20:02.100000  [**] [1:2001219:20] ET SCAN Nmap Scripting Engine [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:51002 -> 10.20.1.15:80',
        '03/19-14:20:03.100000  [**] [1:2001219:20] ET SCAN Nmap Port Probe [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:51003 -> 10.20.1.15:443',
        '03/19-14:20:04.100000  [**] [1:2001219:20] ET SCAN Nmap Port Probe [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:51004 -> 10.20.1.15:3306',
        '03/19-14:20:05.100000  [**] [1:2001219:20] ET SCAN Nmap Port Probe [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 198.51.100.42:51005 -> 10.20.1.15:8080',
        '03/19-14:20:06.100000  [**] [1:2001219:20] ET SSH Brute Force user=admin@empresa.local [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 198.51.100.42:51010 -> 10.20.1.15:22',
        '03/19-14:20:07.100000  [**] [1:2001219:20] ET SSH Brute Force user=root [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 198.51.100.42:51011 -> 10.20.1.15:22',
        '03/19-14:20:08.100000  [**] [1:2001219:20] ET SSH Brute Force user=deploy [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 198.51.100.42:51012 -> 10.20.1.15:22',
        '03/19-14:20:09.100000  [**] [1:2001219:20] ET SSH Brute Force user=ubuntu [**] [Classification: Attempted User Privilege Gain] [Priority: 1] {TCP} 198.51.100.42:51013 -> 10.20.1.15:22'
      ];
      await fetch('/api/v1/events', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rawLogs: sampleLogs })
      });
      await refreshAll();
    }

    refreshAll();
  </script>
</body>
</html>`;
}
