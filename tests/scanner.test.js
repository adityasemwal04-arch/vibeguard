import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseGitHubRepoUrl } from '../src/githubScanner.js';
import { scanProject, scanSnippet } from '../src/scanner.js';

test('scanProject flags common vibe-coded security issues and gives fix prompts', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vibeguard-'));
  try {
    // Intentionally insecure sample app (dummy secret shape only)
    fs.writeFileSync(path.join(tmp, '.env'), 'PORT=3000\n');
    fs.writeFileSync(
      path.join(tmp, 'server.js'),
      [
        'import express from "express";',
        'const app = express();',
        'app.use(cors());',
        'const key = "sk-1234567890abcdefghijklmno";',
        'const q = `SELECT * FROM users WHERE id = ${userId}`;',
        'eval("1+1");',
      ].join('\n')
    );

    const report = scanProject(tmp);
    const ids = new Set(report.findings.map((f) => f.id));

    assert.equal(report.verdict, 'CRITICAL_RISK');
    assert.ok(report.score < 50);
    assert.ok(ids.has('HARDCODED_OPENAI_KEY'));
    assert.ok(ids.has('OPEN_CORS'));
    assert.ok(ids.has('SQL_TEMPLATE_INTERPOLATION'));
    assert.ok(ids.has('DANGEROUS_EVAL'));
    assert.ok(ids.has('ENV_NOT_IGNORED'));
    assert.ok(ids.has('MISSING_RATE_LIMIT'));
    for (const f of report.findings) {
      assert.ok(f.fixPrompt.length > 20);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scanProject passes a clean app with 100 score', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vibeguard-clean-'));
  try {
    fs.writeFileSync(path.join(tmp, '.gitignore'), '.env\nnode_modules\n');
    fs.writeFileSync(
      path.join(tmp, 'server.js'),
      'import express from "express";\nconst app = express();\napp.use(rateLimit());\nredis.eval("return 1");\n'
    );

    const report = scanProject(tmp);
    assert.equal(report.score, 100);
    assert.equal(report.verdict, 'READY');
    assert.equal(report.findings.length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('scanSnippet ignores comments and vibeguard-ignore pragma lines', () => {
  const code = [
    '// eval("commented out");',
    'const x = eval("safe"); // vibeguard-ignore',
    'const ok = 1;',
  ].join('\n');
  const report = scanSnippet(code, 'clean.js');
  assert.equal(report.score, 100);
  assert.equal(report.findings.length, 0);
});

test('parseGitHubRepoUrl accepts valid public repo URLs and rejects SSRF attempts', () => {
  const parsed = parseGitHubRepoUrl('https://github.com/adityasemwal04-arch/rate-limiter-proxy.git');
  assert.equal(parsed.owner, 'adityasemwal04-arch');
  assert.equal(parsed.repo, 'rate-limiter-proxy');
  assert.equal(
    parsed.tarballUrl,
    'https://api.github.com/repos/adityasemwal04-arch/rate-limiter-proxy/tarball'
  );

  assert.throws(() => parseGitHubRepoUrl('http://github.com/a/b'));
  assert.throws(() => parseGitHubRepoUrl('https://evil.com/a/b'));
  assert.throws(() => parseGitHubRepoUrl('http://127.0.0.1:8080/a/b'));
  assert.throws(() => parseGitHubRepoUrl('https://user:pass@github.com/a/b'));
  assert.throws(() => parseGitHubRepoUrl('https://github.com/only-owner'));
});

test('scanSnippet catches Supabase service_role, JWT misconfigs, and XSS sinks', () => {
  const code = [
    'const s = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;',
    'const JWT_SECRET = "my-super-weak-secret";',
    'jwt.verify(token, key, { algorithms: ["none"] });',
    'el.innerHTML = userInput;',
  ].join('\n');

  const report = scanSnippet(code, 'auth.js');
  const ids = new Set(report.findings.map((f) => f.id));

  assert.equal(report.verdict, 'CRITICAL_RISK');
  assert.ok(ids.has('SUPABASE_SERVICE_ROLE_EXPOSED'));
  assert.ok(ids.has('HARDCODED_JWT_SECRET'));
  assert.ok(ids.has('JWT_NONE_ALG'));
  assert.ok(ids.has('UNSAFE_INNER_HTML'));
});
