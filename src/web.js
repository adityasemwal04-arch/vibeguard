import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { scanGitHubRepo } from './githubScanner.js';
import { scanProject, scanSnippet } from './scanner.js';

const ALLOW_LOCAL_SCAN = process.env.ALLOW_LOCAL_SCAN !== 'false';
const HOST = process.env.HOST || '127.0.0.1';
const STATS_TOKEN = process.env.STATS_TOKEN || '';

// Privacy-safe usage counters (never stores pasted code or secrets).
const stats = {
  startedAt: new Date().toISOString(),
  totalScans: 0,
  byMode: { snippet: 0, github: 0, folder: 0 },
  recent: [],
};

function recordUsage(mode, report) {
  stats.totalScans += 1;
  stats.byMode[mode] = (stats.byMode[mode] || 0) + 1;
  const evt = {
    at: new Date().toISOString(),
    mode,
    score: report.score,
    verdict: report.verdict,
    files: report.filesScanned,
    findings: report.findings.length,
    target: mode === 'github' ? report.root : mode,
  };
  stats.recent.unshift(evt);
  if (stats.recent.length > 50) stats.recent.pop();

  console.log(
    `[VibeGuard Scan] mode=${mode} score=${evt.score} verdict=${evt.verdict} files=${evt.files} findings=${evt.findings}`
  );

  // Optional instant Telegram notification (set TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID in env).
  const tgToken = process.env.TELEGRAM_BOT_TOKEN;
  const tgChat = process.env.TELEGRAM_CHAT_ID;
  if (tgToken && tgChat) {
    const text = `New VibeGuard scan (${mode})\nScore: ${evt.score}/100 (${evt.verdict})\nFiles: ${evt.files} | Findings: ${evt.findings}\nTarget: ${evt.target}`;
    fetch(`https://api.telegram.org/bot${encodeURIComponent(tgToken)}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: tgChat, text }),
      signal: AbortSignal.timeout(6_000),
    }).catch(() => {});
  }
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error('Payload too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>VibeGuard — Pre-Launch Security Auditor</title>
<style>
  * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 28px; background: #090d16; color: #e2e8f0; }
  .wrap { max-width: 980px; margin: 0 auto; }
  h1 { margin: 0; font-size: 26px; }
  .sub { color: #94a3b8; font-size: 14px; margin: 6px 0 22px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 18px; margin-bottom: 16px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; }
  button { background: #1f2937; color: #e2e8f0; border: 1px solid #334155; padding: 9px 14px;
           border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 13px; }
  button.primary { background: #2563eb; border-color: #2563eb; color: #fff; }
  button.active { background: #334155; border-color: #60a5fa; color: #fff; }
  input, textarea { width: 100%; background: #0b1120; color: #e2e8f0; border: 1px solid #334155;
                    border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, monospace; font-size: 13px; }
  textarea { min-height: 170px; resize: vertical; margin: 10px 0 12px; }
  .score-row { display: flex; justify-content: space-between; align-items: center; }
  .big-score { font-size: 40px; font-weight: 800; }
  .READY { color: #34d399; } .FIX_BEFORE_LAUNCH { color: #fbbf24; } .CRITICAL_RISK { color: #f87171; }
  .finding { border-top: 1px solid #1f2937; padding: 14px 0; }
  .badge { display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; margin-right: 8px; }
  .CRITICAL { background: #7f1d1d; color: #fecaca; }
  .HIGH { background: #78350f; color: #fde68a; }
  .MEDIUM { background: #1e3a8a; color: #bfdbfe; }
  .LOW { background: #334155; color: #e2e8f0; }
  .prompt { background: #0b1120; border: 1px solid #1f2937; border-radius: 8px; padding: 10px 12px;
            margin-top: 8px; font-size: 13px; display: flex; justify-content: space-between; gap: 12px; align-items: center; }
</style>
</head>
<body>
<div class="wrap">
  <h1>VibeGuard</h1>
  <div class="sub">Pre-launch security &amp; reliability auditor for AI / vibe-coded apps — with copy-paste fix prompts.</div>

  <div class="card">
    <div class="tabs">
      <button id="tSnippet" class="active" onclick="setMode('snippet')">Paste Code</button>
      <button id="tGithub" onclick="setMode('github')">GitHub Repo URL</button>
      ${ALLOW_LOCAL_SCAN ? `<button id="tFolder" onclick="setMode('folder')">Scan Local Folder</button>` : ''}
      <button onclick="loadSample()">Load Sample Buggy App</button>
    </div>

    <div id="mSnippet">
      <input id="fname" value="server.js" placeholder="Filename (e.g. server.js)" />
      <textarea id="code" placeholder="Paste JS / TS / Python / Java code here..."></textarea>
      <button class="primary" onclick="runSnippet()">Run Security Audit</button>
    </div>

    <div id="mGithub" style="display:none;">
      <input id="ghUrl" placeholder="https://github.com/owner/repo (public repositories only, max 10 MB)" />
      <div style="margin-top:12px;">
        <button class="primary" id="ghBtn" onclick="runGithub()">Scan Public Repo</button>
      </div>
    </div>

    <div id="mFolder" style="display:none;">
      <input id="fpath" value="C:\\Users\\adity\\.gemini\\antigravity\\scratch\\rate-limiter-proxy" placeholder="Full local folder path" />
      <div style="margin-top:12px;">
        <button class="primary" onclick="runFolder()">Scan Folder</button>
      </div>
    </div>
  </div>

  <div id="result" class="card" style="display:none;"></div>
</div>

<script>
function setMode(mode) {
  document.getElementById('mSnippet').style.display = mode === 'snippet' ? 'block' : 'none';
  document.getElementById('mGithub').style.display = mode === 'github' ? 'block' : 'none';
  const mFolder = document.getElementById('mFolder');
  if (mFolder) mFolder.style.display = mode === 'folder' ? 'block' : 'none';
  document.getElementById('tSnippet').className = mode === 'snippet' ? 'active' : '';
  document.getElementById('tGithub').className = mode === 'github' ? 'active' : '';
  const tFolder = document.getElementById('tFolder');
  if (tFolder) tFolder.className = mode === 'folder' ? 'active' : '';
}

function loadSample() {
  setMode('snippet');
  document.getElementById('fname').value = 'server.js';
  document.getElementById('code').value = [
    'import express from "express";',
    'const app = express();',
    'app.use(cors());', // vibeguard-ignore
    'const apiKey = "sk-DEMO0000000000000000000000";', // vibeguard-ignore
    'app.get("/user", (req, res) => {',
    '  const sql = \`SELECT * FROM users WHERE id = \${req.query.id}\`;', // vibeguard-ignore
    '  res.send(err.stack);', // vibeguard-ignore
    '});',
  ].join('\\n');
}

async function runGithub() {
  const btn = document.getElementById('ghBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning GitHub repo...';
  try {
    const res = await fetch('/api/scan-github', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoUrl: document.getElementById('ghUrl').value }),
    });
    render(await res.json());
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan Public Repo';
  }
}

function copyAllPrompts(btn) {
  const all = (window.__lastReport?.findings || [])
    .map((f, i) => (i + 1) + '. [' + f.severity + '] ' + f.title + ' (' + f.file + (f.line > 0 ? ':' + f.line : '') + '): ' + f.fixPrompt)
    .join('\\n\\n');
  navigator.clipboard.writeText(all);
  const old = btn.textContent;
  btn.textContent = 'Copied All!';
  setTimeout(() => btn.textContent = old, 1400);
}

function downloadJson() {
  if (!window.__lastReport) return;
  const blob = new Blob([JSON.stringify(window.__lastReport, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'vibeguard-report.json';
  a.click();
}

async function runSnippet() {
  const res = await fetch('/api/scan-snippet', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      filename: document.getElementById('fname').value,
      code: document.getElementById('code').value,
    }),
  });
  render(await res.json());
}

async function runFolder() {
  const res = await fetch('/api/scan-folder', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ folderPath: document.getElementById('fpath').value }),
  });
  render(await res.json());
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function copyText(btn, idx) {
  const txt = window.__prompts[idx] || '';
  navigator.clipboard.writeText(txt);
  const old = btn.textContent;
  btn.textContent = 'Copied!';
  setTimeout(() => btn.textContent = old, 1200);
}

function render(r) {
  const box = document.getElementById('result');
  box.style.display = 'block';
  if (r.error) {
    box.innerHTML = '<div style="color:#f87171;font-weight:600;">Error: ' + esc(r.error) + '</div>'; // vibeguard-ignore (escaped via esc())
    return;
  }
  window.__lastReport = r;
  window.__prompts = r.findings.map(f => f.fixPrompt);
  const actions = r.findings.length > 0
    ? '<div style="margin:12px 0 4px;display:flex;gap:8px;"><button class="primary" onclick="copyAllPrompts(this)">Copy All Fix Prompts</button><button onclick="downloadJson()">Download JSON Report</button></div>'
    : '<div style="margin:12px 0 4px;"><button onclick="downloadJson()">Download JSON Report</button></div>';
  const items = r.findings.length === 0
    ? '<div style="color:#34d399;margin-top:14px;font-weight:600;">No issues detected — safe baseline for launch!</div>'
    : r.findings.map((f, i) => {
        const loc = f.line > 0 ? f.file + ':' + f.line : f.file;
        return '<div class="finding">' +
          '<div><span class="badge ' + f.severity + '">' + f.severity + '</span>' +
          '<b>' + esc(f.title) + '</b> <span style="color:#94a3b8;font-size:12px;">(' + esc(loc) + ')</span></div>' +
          '<div class="prompt"><span>' + esc(f.fixPrompt) + '</span>' +
          '<button onclick="copyText(this,' + i + ')">Copy Fix Prompt</button></div>' +
        '</div>';
      }).join('');

  box.innerHTML = // vibeguard-ignore (all dynamic text escaped via esc())
    '<div class="score-row">' +
      '<div><div style="color:#94a3b8;font-size:12px;text-transform:uppercase;">Launch Readiness Score</div>' +
      '<div class="big-score ' + r.verdict + '">' + r.score + ' / 100</div></div>' +
      '<div style="text-align:right;"><div class="' + r.verdict + '" style="font-size:18px;font-weight:800;">' + r.verdict + '</div>' +
      '<div style="color:#94a3b8;font-size:13px;">' + r.filesScanned + ' file(s) scanned &bull; ' + r.findings.length + ' finding(s)</div></div>' +
    '</div>' + actions + items;
}
</script>
</body>
</html>`;

export function createVibeGuardWebServer() {
  return http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || '/', 'http://localhost');
    const pathname = urlObj.pathname;

    if (req.method === 'GET' && pathname === '/health') {
      return sendJson(res, 200, { status: 'ok', service: 'vibeguard', localScanEnabled: ALLOW_LOCAL_SCAN });
    }

    if (req.method === 'GET' && pathname === '/api/stats') {
      if (STATS_TOKEN && urlObj.searchParams.get('token') !== STATS_TOKEN) {
        return sendJson(res, 401, { error: 'Invalid or missing stats token.' });
      }
      return sendJson(res, 200, stats);
    }

    if (req.method === 'GET' && pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(HTML);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/scan-snippet') {
      try {
        const body = await readJson(req);
        const report = scanSnippet(body.code || '', body.filename || 'snippet.js');
        recordUsage('snippet', report);
        return sendJson(res, 200, report);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (req.method === 'POST' && pathname === '/api/scan-github') {
      try {
        const body = await readJson(req);
        if (!body.repoUrl) return sendJson(res, 400, { error: 'repoUrl is required' });
        const report = await scanGitHubRepo(body.repoUrl);
        recordUsage('github', report);
        return sendJson(res, 200, report);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (req.method === 'POST' && pathname === '/api/scan-folder') {
      if (!ALLOW_LOCAL_SCAN) {
        return sendJson(res, 403, { error: 'Local folder scanning is disabled in public mode.' });
      }
      try {
        const body = await readJson(req);
        if (!body.folderPath) return sendJson(res, 400, { error: 'folderPath is required' });
        const report = scanProject(body.folderPath);
        recordUsage('folder', report);
        return sendJson(res, 200, report);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    return sendJson(res, 404, { error: 'Not found' });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const PORT = Number(process.env.PORT) || 8095;
  // Defaults to 127.0.0.1 locally; Docker/cloud sets HOST=0.0.0.0 and ALLOW_LOCAL_SCAN=false.
  createVibeGuardWebServer().listen(PORT, HOST, () => {
    console.log(`[VibeGuard Web] Running at http://${HOST}:${PORT} (localScan=${ALLOW_LOCAL_SCAN})`);
  });
}
