// Intentionally vulnerable localhost web app — a DAST target for secscan e2e (nuclei / ZAP).
// DO NOT deploy. Every handler below contains a deliberate, well-known web weakness so that
// dynamic scanners have something to find. It only ever binds to localhost, and the secscan
// allowlist (ADR-0003) must still explicitly permit the host:port before any scan runs.
/* eslint-disable */
'use strict';
const express = require('express');

const app = express();
const PORT = Number(process.env.PORT || 3000);

// Health endpoint so the scanner harness can wait for readiness.
app.get('/health', (_req, res) => res.json({ ok: true }));

// Reflected XSS: user input echoed into HTML without escaping.
app.get('/search', (req, res) => {
  const q = String(req.query.q || '');
  res.type('html').send(`<h1>Results for ${q}</h1>`);
});

// Open redirect: attacker-controlled destination.
app.get('/go', (req, res) => {
  res.redirect(String(req.query.url || '/'));
});

// Missing security headers + verbose error surface.
app.get('/debug', (_req, res) => {
  res.json({ env: process.env });
});

app.get('/', (_req, res) => {
  res.type('html').send('<a href="/search?q=hello">search</a> <a href="/go?url=/">go</a>');
});

app.listen(PORT, '127.0.0.1', () => {
  // eslint-disable-next-line no-console
  console.log(`vuln-app listening on http://127.0.0.1:${PORT}`);
});
