'use strict';
const http = require('http');
const os   = require('os');

const PORT    = parseInt(process.env.PORT || '3000', 10);
const VERSION = '1.0.0';

// Secrets come from env/secrets manager, NOT Dockerfile
const DB_PASS = process.env.DB_PASSWORD || '(not set)';

const server = http.createServer((req, res) => {
  res.setHeader('Content-Type', 'application/json');
  // GOOD: never expose secrets in responses
  if (req.url === '/health') {
    res.writeHead(200);
    res.end(JSON.stringify({ status: 'healthy', version: VERSION }));
    return;
  }
  if (req.url === '/info') {
    res.writeHead(200);
    res.end(JSON.stringify({
      app:      'Day 10 — Secure Container',
      version:  VERSION,
      user:     os.userInfo().username,
      uid:      process.getuid ? process.getuid() : 'N/A',
      platform: os.platform(),
      node:     process.version,
      // GOOD: showing DB_PASS is set, but not the value
      db_configured: DB_PASS !== '(not set)',
    }));
    return;
  }
  res.writeHead(404);
  res.end(JSON.stringify({ error: 'not found' }));
});

server.listen(PORT, () => {
  console.log(`Secure app running on port ${PORT} as user ${os.userInfo().username}`);
});

process.on('SIGTERM', () => { server.close(() => process.exit(0)); });
