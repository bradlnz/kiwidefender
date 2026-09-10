import { createServer } from 'node:http';
import { Defender } from '@kiwidefender/node';

const application = 'sdk-demo.node';
const engine = new Defender(application);
const now = Math.floor(Date.now() / 1000);
engine.activate(JSON.stringify({
  version: 1, application, generation: 1, not_before: now - 60,
  expires_at: now + 365 * 86400, mode: 'enforce', blocked: [],
  rules: ['health', 'items'].map(resource => ({
    id: resource, effect: 'allow', operation: 'http.request',
    action: 'GET', resource, scope: 'demo:read',
  })),
  rate: { limit: 120, window_seconds: 60, max_subjects: 1 },
}));
const routes = new Map([['/health', 'health'], ['/items', 'items'], ['/blocked', 'blocked']]);
const server = createServer({ maxHeaderSize: 8192, requestTimeout: 5000, headersTimeout: 5000 }, (req, res) => {
  const resource = routes.get(req.url?.split('?')[0]);
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Connection', 'close');
  if (!resource) { res.writeHead(404).end('{"error":"not_found"}\n'); return; }
  // Only synthetic public data: authority is server-owned, never client headers.
  const decision = engine.decide({
    principal: { tenant: 'demo', subject: 'public-demo', scopes: ['demo:read'], expires_at: Math.floor(Date.now() / 1000) + 60 },
    target_tenant: 'demo', operation: 'http.request', action: req.method, resource,
  });
  res.setHeader('X-Kiwi-Decision', decision.reason);
  if (decision.retry_after) res.setHeader('Retry-After', String(decision.retry_after));
  const body = decision.allowed
    ? { service: application, sdk: '@kiwidefender/node', synthetic: true, ...(resource === 'items' ? { items: ['kiwi', 'apple', 'pear'] } : { ok: true }) }
    : { error: decision.reason };
  res.writeHead(decision.status).end(JSON.stringify(body) + '\n');
});
server.timeout = 5000;
server.maxConnections = 32;
// Metadata only; drain the SDK's bounded queue outside the request path.
setInterval(() => {
  for (const decision of engine.drainEvents()) console.log(JSON.stringify({ service: application, ...decision }));
}, 1000).unref();
server.listen(Number(process.env.PORT || 8084), process.env.HOST || '127.0.0.1');
process.on('SIGTERM', () => server.close());
