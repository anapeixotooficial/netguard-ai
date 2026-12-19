import crypto from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import { CorrelationEngine, type CorrelationConfig } from './correlator/engine.js';
import { renderDashboardHtml } from './dashboard/html.js';
import { parseLogBatch } from './parsers/logs.js';
import { PlaybookGateError } from './playbooks/advisor.js';
import {
  DecisionPayloadSchema,
  IngestPayloadSchema,
  type SecurityEvent,
} from './types.js';

export interface ServerOptions {
  logger?: boolean;
  correlationConfig?: Partial<CorrelationConfig>;
}

export interface NetGuardApp {
  app: FastifyInstance;
  engine: CorrelationEngine;
}

export function buildServer(options: ServerOptions = {}): NetGuardApp {
  const app = Fastify({ logger: options.logger ?? false });
  const engine = new CorrelationEngine(options.correlationConfig);
  const startedAt = new Date().toISOString();

  app.get('/', async (_request, reply) => {
    reply.type('text/html; charset=utf-8').send(renderDashboardHtml());
  });

  app.get('/health', async () => ({
    status: 'ok',
    service: 'netguard-ai',
    version: '0.1.0',
    startedAt,
    humanApprovalEnforced: true,
  }));

  app.get('/metrics', async () => engine.getMetrics());

  app.post('/api/v1/events', async (request, reply) => {
    const parsedBody = IngestPayloadSchema.safeParse(request.body);
    if (!parsedBody.success) {
      return reply.status(400).send({
        error: 'Payload inválido para ingestão de eventos.',
        details: parsedBody.error.flatten(),
      });
    }

    const body = parsedBody.data;
    const rawLines: string[] = [];
    if (body.rawLog) {
      rawLines.push(...body.rawLog.split(/\r?\n/));
    }
    if (body.rawLogs) {
      for (const entry of body.rawLogs) {
        rawLines.push(...entry.split(/\r?\n/));
      }
    }

    const { events: parsedFromLogs, failedLines } = parseLogBatch(rawLines);
    const structuredEvents: SecurityEvent[] = (body.events ?? []).map((e) => ({
      id: e.id ?? `evt-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: e.timestamp ?? new Date().toISOString(),
      source: e.source,
      signature: e.signature,
      classification: e.classification,
      priority: e.priority,
      protocol: e.protocol,
      srcIp: e.srcIp,
      srcPort: e.srcPort,
      dstIp: e.dstIp,
      dstPort: e.dstPort,
      bytes: e.bytes ?? 0,
      action: e.action ?? 'ALERT',
      raw: e.raw ?? JSON.stringify(e),
    }));

    const allEvents = [...parsedFromLogs, ...structuredEvents];
    const incidentsTriggered = engine.ingestEvents(allEvents);

    return reply.status(202).send({
      ingestedCount: allEvents.length,
      failedCount: failedLines.length,
      failedLines,
      incidentsTriggeredCount: incidentsTriggered.length,
      incidentsTriggered,
    });
  });

  app.get('/api/v1/incidents', async () => {
    const incidents = engine.listIncidents();
    return {
      total: incidents.length,
      incidents,
    };
  });

  app.get<{ Params: { id: string } }>('/api/v1/incidents/:id', async (request, reply) => {
    const incident = engine.getIncident(request.params.id);
    if (!incident) {
      return reply.status(404).send({ error: `Incidente ${request.params.id} não encontrado.` });
    }
    return incident;
  });

  app.post<{ Params: { id: string } }>(
    '/api/v1/incidents/:id/approve',
    async (request, reply) => {
      const parsedBody = DecisionPayloadSchema.safeParse(request.body);
      if (!parsedBody.success) {
        return reply.status(400).send({
          error: 'Dados de aprovação inválidos.',
          details: parsedBody.error.flatten(),
        });
      }

      try {
        const updated = engine.approveIncident(
          request.params.id,
          parsedBody.data.operator,
          parsedBody.data.reason,
        );
        return reply.status(200).send(updated);
      } catch (err) {
        if (err instanceof PlaybookGateError) {
          return reply.status(err.statusCode).send({ error: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { id: string } }>(
    '/api/v1/incidents/:id/reject',
    async (request, reply) => {
      const parsedBody = DecisionPayloadSchema.safeParse(request.body);
      if (!parsedBody.success) {
        return reply.status(400).send({
          error: 'Dados de rejeição inválidos.',
          details: parsedBody.error.flatten(),
        });
      }

      try {
        const updated = engine.rejectIncident(
          request.params.id,
          parsedBody.data.operator,
          parsedBody.data.reason,
        );
        return reply.status(200).send(updated);
      } catch (err) {
        if (err instanceof PlaybookGateError) {
          return reply.status(err.statusCode).send({ error: err.message });
        }
        throw err;
      }
    },
  );

  return { app, engine };
}
