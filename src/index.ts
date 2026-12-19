import { buildServer } from './server.js';

const host = process.env.HOST ?? '127.0.0.1';
const port = Number(process.env.PORT ?? 3080);
const windowSeconds = Number(process.env.CORRELATION_WINDOW_SECONDS ?? 300);

const { app } = buildServer({
  logger: process.env.LOG_LEVEL !== 'silent',
  correlationConfig: {
    windowSeconds: Number.isNaN(windowSeconds) ? 300 : windowSeconds,
  },
});

try {
  await app.listen({ host, port });
  console.log(`NetGuard AI em execução em http://${host}:${port} (aprovação humana obrigatória)`);
} catch (err) {
  app.log.error(err);
  process.exit(1);
}
