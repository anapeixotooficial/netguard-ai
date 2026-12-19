import { afterEach, describe, expect, it } from 'vitest';
import { buildServer } from '../src/server.js';

describe('HTTP API (server.ts)', () => {
  const closers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const close = closers.pop();
      if (close) await close();
    }
  });

  it('serves health, metrics and the dark-mode dashboard HTML', async () => {
    const { app } = buildServer();
    closers.push(() => app.close());

    const health = await app.inject({ method: 'GET', url: '/health' });
    expect(health.statusCode).toBe(200);
    expect(health.json()).toMatchObject({
      status: 'ok',
      service: 'netguard-ai',
      humanApprovalEnforced: true,
    });

    const dash = await app.inject({ method: 'GET', url: '/' });
    expect(dash.statusCode).toBe(200);
    expect(dash.headers['content-type']).toContain('text/html');
    expect(dash.body).toContain('NetGuard AI');
    expect(dash.body).toContain('ZERO AUTO-EXECUÇÃO');
  });

  it('ingests raw logs, correlates incidents, and enforces approve/reject endpoints', async () => {
    const { app } = buildServer();
    closers.push(() => app.close());

    const rawLogs = [
      '03/19-15:10:01.000000  [**] [1:2001219:20] ET SSH Brute Force user=root [**] [Priority: 1] {TCP} 198.51.100.33:50001 -> 10.20.1.15:22',
      '03/19-15:10:02.000000  [**] [1:2001219:20] ET SSH Brute Force user=admin [**] [Priority: 1] {TCP} 198.51.100.33:50002 -> 10.20.1.15:22',
      '03/19-15:10:03.000000  [**] [1:2001219:20] ET SSH Brute Force user=deploy [**] [Priority: 1] {TCP} 198.51.100.33:50003 -> 10.20.1.15:22',
      '03/19-15:10:04.000000  [**] [1:2001219:20] ET SSH Brute Force user=test [**] [Priority: 1] {TCP} 198.51.100.33:50004 -> 10.20.1.15:22',
      '03/19-15:10:05.000000  [**] [1:2001219:20] ET SSH Brute Force user=ubuntu [**] [Priority: 1] {TCP} 198.51.100.33:50005 -> 10.20.1.15:22',
    ];

    const ingestRes = await app.inject({
      method: 'POST',
      url: '/api/v1/events',
      payload: { rawLogs },
    });
    expect(ingestRes.statusCode).toBe(202);
    const ingestJson = ingestRes.json() as {
      ingestedCount: number;
      incidentsTriggered: Array<{ id: string; playbook: { status: string } }>;
    };
    expect(ingestJson.ingestedCount).toBe(5);
    expect(ingestJson.incidentsTriggered.length).toBeGreaterThanOrEqual(1);

    const incidentId = ingestJson.incidentsTriggered[0]!.id;

    // Invalid approval payload (short reason) -> 400
    const badApprove = await app.inject({
      method: 'POST',
      url: `/api/v1/incidents/${incidentId}/approve`,
      payload: { operator: 'ana', reason: 'ok' },
    });
    expect(badApprove.statusCode).toBe(400);

    // Valid approval -> 200
    const okApprove = await app.inject({
      method: 'POST',
      url: `/api/v1/incidents/${incidentId}/approve`,
      payload: { operator: 'ana.peixoto', reason: 'Confirmado ataque SSH em ambiente de teste.' },
    });
    expect(okApprove.statusCode).toBe(200);
    expect(okApprove.json().playbook.status).toBe('APPROVED');
    expect(okApprove.json().playbook.autoExecuted).toBe(false);

    // Subsequent reject on already approved incident -> 409
    const conflictReject = await app.inject({
      method: 'POST',
      url: `/api/v1/incidents/${incidentId}/reject`,
      payload: { operator: 'ana.peixoto', reason: 'Tentativa após aprovação.' },
    });
    expect(conflictReject.statusCode).toBe(409);

    // Metrics verify 0 auto-executions
    const metricsRes = await app.inject({ method: 'GET', url: '/metrics' });
    expect(metricsRes.statusCode).toBe(200);
    expect(metricsRes.json()).toMatchObject({
      totalEventsIngested: 5,
      approvedPlaybooks: 1,
      autoExecutedCount: 0,
    });
  });

  it('returns 400 when ingest payload is empty and 404 for unknown incident id', async () => {
    const { app } = buildServer();
    closers.push(() => app.close());

    const emptyIngest = await app.inject({
      method: 'POST',
      url: '/api/v1/events',
      payload: {},
    });
    expect(emptyIngest.statusCode).toBe(400);

    const missingInc = await app.inject({
      method: 'GET',
      url: '/api/v1/incidents/INC-UNKNOWN',
    });
    expect(missingInc.statusCode).toBe(404);
  });
});
