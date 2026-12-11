import { Hono } from 'hono';
import {
  handleZoneAudit,
  handleAccountAudit,
  handleTestConnection,
  handleHistory,
  handleAuditFindings,
  handleDrift,
  handleReportDownload,
  handleStatus,
} from './api/routes.js';
import { processQueue } from './queue/index.js';
import { handleOAuthStart, handleOAuthCallback } from './auth/routes.js';
import { Landing } from './ui/Landing.jsx';
import { Dashboard } from './ui/Dashboard.jsx';

// Security headers for the HTML routes. Fonts, styles, scripts and XHR are all
// same-origin now (self-hosted fonts + an external client bundle), so the CSP
// drops 'unsafe-inline' for scripts entirely — only inline <style> remains.
const HTML_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data: https://img.shields.io",
    "connect-src 'self' https://api.cloudflare.com",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; '),
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const doc = (node) => '<!DOCTYPE html>' + node.toString();

const app = new Hono();

// ── UI (SSR) ────────────────────────────────────────────────────────────────
app.get('/', (c) => c.html(doc(<Landing />), 200, HTML_HEADERS));
app.get('/index.html', (c) => c.html(doc(<Landing />), 200, HTML_HEADERS));
app.get('/audit', (c) => c.html(doc(<Dashboard />), 200, HTML_HEADERS));

// ── API (existing handlers, reused verbatim) ─────────────────────────────────
app.post('/api/audit/zone', (c) => handleZoneAudit(c.req.raw, c.env));
app.post('/api/audit/account', (c) => handleAccountAudit(c.req.raw, c.env));
app.post('/api/test-connection', (c) => handleTestConnection(c.req.raw, c.env));
app.get('/api/status', (c) => handleStatus(c.env));
app.get('/api/history/:zoneId{[a-f0-9]{32}}', (c) => handleHistory(c.req.param('zoneId'), c.req.raw, c.env));
app.get('/api/audit/:auditId/findings', (c) => handleAuditFindings(c.req.param('auditId'), c.req.raw, c.env));
app.get('/api/drift/:zoneId{[a-f0-9]{32}}', (c) => handleDrift(c.req.param('zoneId'), c.req.raw, c.env));
app.get('/api/report', (c) => handleReportDownload(c.req.raw, c.env));

// ── OAuth: "Connect with Cloudflare" ─────────────────────────────────────────
app.get('/auth/cf/start', (c) => handleOAuthStart(c.req.raw, c.env));
app.get('/auth/cf/callback', (c) => handleOAuthCallback(c.req.raw, c.env));

// Same-origin CORS only — the UI is served by this same Worker, so there is no
// legitimate cross-origin browser caller and we never send a wildcard.
app.options('*', (c) => {
  const origin = c.req.header('Origin');
  const headers = { Vary: 'Origin' };
  const url = new URL(c.req.url);
  if (origin && origin === url.origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type';
  }
  return c.body(null, 204, headers);
});

app.notFound((c) => c.json({ error: 'Not found' }, 404));

export default {
  fetch: app.fetch,
  async queue(batch, env) {
    return processQueue(batch, env);
  },
};
