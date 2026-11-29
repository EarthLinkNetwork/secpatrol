// Intentionally vulnerable sample code for secscan E2E / fixture generation.
// DO NOT deploy. Every finding here is expected by tests.
const express = require('express');
const { exec } = require('child_process');
const app = express();

// XSS: user input reflected into HTML response
app.get('/greet', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

// Command injection: user input passed to shell
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => {
    res.send(stdout);
  });
});

// Hardcoded credentials (gitleaks targets). Fake values, valid-looking formats.
const AWS_ACCESS_KEY_ID = 'AKIAQ3EGPMZ7TBWOQ5JD';
const AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
const GITHUB_TOKEN = 'ghp_wLkXyZ4tQ9rA2bC7dE1fG8hJ3kM6nP0sT5uV';

// eval of user input
app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.listen(3000);
module.exports = { AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY };
