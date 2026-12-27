import fs from 'node:fs';
import path from 'node:path';
import { LINE_RULES, PROJECT_FIX_PROMPTS } from './rules.js';

const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '__pycache__']);
const SCAN_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.env', '.json']);
const MAX_FILE_BYTES = 512_000;

function walkFiles(dir, files = [], skippedDirs = []) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    if (err.code === 'EPERM' || err.code === 'EACCES') {
      skippedDirs.push(dir);
      return files;
    }
    throw err;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) walkFiles(full, files, skippedDirs);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (SCAN_EXTS.has(ext) || entry.name === '.env') {
        files.push(full);
      }
    }
  }
  return files;
}

function shouldSkipLine(line, ext) {
  if (line.includes('vibeguard-ignore')) return true;
  if (ext === '.env') return false;
  const trimmed = line.trim();
  if (!trimmed) return true;
  return trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*');
}

export function scanSnippet(code, filename = 'snippet.js') {
  const ext = path.extname(filename).toLowerCase();
  const findings = [];
  const lines = String(code || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (shouldSkipLine(line, ext)) continue;
    for (const rule of LINE_RULES) {
      if (rule.pattern.test(line)) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          penalty: rule.penalty,
          title: rule.title,
          file: filename,
          line: i + 1,
          fixPrompt: rule.fixPrompt,
        });
      }
    }
  }
  const hasWebServer = /\b(express\(|FastAPI\(|Flask\(|fastify\()/i.test(code || '');
  const hasRateLimiter = /\b(rateLimit|rateLimiter|tokenBucket|SlowApi|Limiter\(|429)\b/i.test(code || '');
  if (hasWebServer && !hasRateLimiter) {
    findings.push({
      id: 'MISSING_RATE_LIMIT',
      severity: 'MEDIUM',
      penalty: 10,
      title: 'Web server detected without obvious rate-limiting protection',
      file: filename,
      line: 0,
      fixPrompt: PROJECT_FIX_PROMPTS.MISSING_RATE_LIMIT,
    });
  }

  const totalPenalty = findings.reduce((sum, f) => sum + f.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  let verdict = 'READY';
  if (findings.some((f) => f.severity === 'CRITICAL') || score < 60) {
    verdict = 'CRITICAL_RISK';
  } else if (score < 85) {
    verdict = 'FIX_BEFORE_LAUNCH';
  }

  return { root: filename, filesScanned: 1, score, verdict, findings };
}

export function scanProject(targetDir) {
  const root = path.resolve(targetDir);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new Error(`Target directory does not exist: ${root}`);
  }

  const files = walkFiles(root);
  const findings = [];
  let hasWebServer = false;
  let hasRateLimiter = false;

  for (const filePath of files) {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) continue;

    const rel = path.relative(root, filePath).replace(/\\/g, '/');
    const isExampleEnv = rel.endsWith('.env.example');
    const content = fs.readFileSync(filePath, 'utf8');

    if (/\b(express\(|FastAPI\(|Flask\(|fastify\()/i.test(content)) {
      hasWebServer = true;
    }
    if (/\b(rateLimit|rateLimiter|tokenBucket|SlowApi|Limiter\(|429)\b/i.test(content)) {
      hasRateLimiter = true;
    }

    if (isExampleEnv || rel.startsWith('tests/') || rel.includes('/tests/')) continue;

    const lines = content.split(/\r?\n/);
    const ext = path.extname(rel).toLowerCase();
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (shouldSkipLine(line, ext)) continue;
      for (const rule of LINE_RULES) {
        if (rule.pattern.test(line)) {
          findings.push({
            id: rule.id,
            severity: rule.severity,
            penalty: rule.penalty,
            title: rule.title,
            file: rel,
            line: i + 1,
            fixPrompt: rule.fixPrompt,
          });
        }
      }
    }
  }

  // Project-level check: .env present without .gitignore entry
  const envExists = fs.existsSync(path.join(root, '.env'));
  const gitignorePath = path.join(root, '.gitignore');
  if (envExists) {
    const gi = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
    const ignoresEnv = /(^|\r?\n)\.env(\s|$|\*)/.test(gi);
    if (!ignoresEnv) {
      findings.push({
        id: 'ENV_NOT_IGNORED',
        severity: 'HIGH',
        penalty: 15,
        title: '.env file exists without being ignored in .gitignore',
        file: '.gitignore',
        line: 0,
        fixPrompt: PROJECT_FIX_PROMPTS.ENV_NOT_IGNORED,
      });
    }
  }

  // Project-level check: web server without rate limiting
  if (hasWebServer && !hasRateLimiter) {
    findings.push({
      id: 'MISSING_RATE_LIMIT',
      severity: 'MEDIUM',
      penalty: 10,
      title: 'Web server detected without obvious rate-limiting protection',
      file: '(project)',
      line: 0,
      fixPrompt: PROJECT_FIX_PROMPTS.MISSING_RATE_LIMIT,
    });
  }

  const totalPenalty = findings.reduce((sum, f) => sum + f.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  let verdict = 'READY';
  if (findings.some((f) => f.severity === 'CRITICAL') || score < 60) {
    verdict = 'CRITICAL_RISK';
  } else if (score < 85) {
    verdict = 'FIX_BEFORE_LAUNCH';
  }

  return {
    root,
    filesScanned: files.length,
    score,
    verdict,
    findings,
  };
}
