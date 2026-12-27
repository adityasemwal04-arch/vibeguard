import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanProject, scanSnippet } from './scanner.js';

const MAX_ARCHIVE_BYTES = 25 * 1024 * 1024; // 25 MB tarball fast-path limit
const MAX_TREE_FILES = 150; // Safety cap for code-only fallback on huge repos
const MAX_CODE_FILE_BYTES = 512_000;
const FETCH_TIMEOUT_MS = 45_000;
const GITHUB_NAME_RE = /^[A-Za-z0-9._-]+$/;

const IGNORE_PREFIXES = ['node_modules/', '.git/', 'dist/', 'build/', '.next/', '__pycache__/'];
const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.env', '.json']);

/**
 * Strictly validates a public GitHub repo URL to prevent SSRF or arbitrary downloads.
 */
export function parseGitHubRepoUrl(rawUrl) {
  let url;
  try {
    url = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid URL format. Example: https://github.com/owner/repo');
  }

  if (url.protocol !== 'https:') {
    throw new Error('Only https://github.com URLs are allowed.');
  }
  if (url.hostname !== 'github.com') {
    throw new Error('Only github.com repositories are supported.');
  }
  if (url.username || url.password) {
    throw new Error('Embedded credentials in URLs are not allowed.');
  }

  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 2) {
    throw new Error('Please provide a full repo URL: https://github.com/owner/repo');
  }

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (
    !GITHUB_NAME_RE.test(owner) ||
    !GITHUB_NAME_RE.test(repo) ||
    owner === '.' ||
    owner === '..' ||
    repo === '.' ||
    repo === '..'
  ) {
    throw new Error('Invalid GitHub owner or repository name.');
  }

  return { owner, repo, tarballUrl: `https://api.github.com/repos/${owner}/${repo}/tarball` };
}

function isScannableTreeBlob(item) {
  if (!item || item.type !== 'blob') return false;
  if (item.size > MAX_CODE_FILE_BYTES) return false;
  const p = item.path.replace(/\\/g, '/');
  if (IGNORE_PREFIXES.some((prefix) => p.startsWith(prefix) || p.includes(`/${prefix}`))) {
    return false;
  }
  if (p.endsWith('.env.example') || p.startsWith('tests/') || p.includes('/tests/')) {
    return false;
  }
  const base = path.posix.basename(p);
  if (base === '.env' || base === '.gitignore') return true;
  const ext = path.posix.extname(p).toLowerCase();
  return CODE_EXTS.has(ext);
}

/**
 * Code-only scanner for HUGE repos (e.g. 150 MB of images/videos, <1 MB of code).
 * Uses GitHub Trees API (1 call) + raw.githubusercontent.com (skips REST rate limits).
 */
async function scanLargeRepoCodeOnly(owner, repo, defaultBranch, headers, fetchImpl) {
  const treeRes = await fetchImpl(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(defaultBranch)}?recursive=1`,
    { headers, signal: AbortSignal.timeout(20_000) }
  );
  if (!treeRes.ok) {
    throw new Error(`Could not list repository files (HTTP ${treeRes.status}).`);
  }

  const treeData = await treeRes.json();
  const candidates = (treeData.tree || []).filter(isScannableTreeBlob).slice(0, MAX_TREE_FILES);

  const findings = [];
  let hasEnv = false;
  let gitignoreText = '';
  let hasWebServer = false;
  let hasRateLimiter = false;
  let filesScanned = 0;

  // Fetch code files in small parallel batches of 8 for speed without hammering GitHub.
  for (let i = 0; i < candidates.length; i += 8) {
    const batch = candidates.slice(i, i + 8);
    const results = await Promise.all(
      batch.map(async (item) => {
        const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(defaultBranch)}/${item.path
          .split('/')
          .map(encodeURIComponent)
          .join('/')}`;
        const r = await fetchImpl(rawUrl, { signal: AbortSignal.timeout(12_000) });
        if (!r.ok) return null;
        return { file: item.path, content: await r.text() };
      })
    );

    for (const entry of results) {
      if (!entry) continue;
      filesScanned += 1;
      const base = path.posix.basename(entry.file);
      if (base === '.env') hasEnv = true;
      if (entry.file === '.gitignore') {
        gitignoreText = entry.content;
        continue;
      }

      if (/\b(express\(|FastAPI\(|Flask\(|fastify\()/i.test(entry.content)) hasWebServer = true;
      if (/\b(rateLimit|rateLimiter|tokenBucket|SlowApi|Limiter\(|429)\b/i.test(entry.content)) {
        hasRateLimiter = true;
      }

      const sub = scanSnippet(entry.content, entry.file);
      for (const f of sub.findings) {
        if (f.id !== 'MISSING_RATE_LIMIT') findings.push(f);
      }
    }
  }

  if (hasEnv && !/(^|\r?\n)\.env(\s|$|\*)/.test(gitignoreText)) {
    findings.push({
      id: 'ENV_NOT_IGNORED',
      severity: 'HIGH',
      penalty: 15,
      title: '.env file exists without being ignored in .gitignore',
      file: '.gitignore',
      line: 0,
      fixPrompt:
        'Add `.env` and `.env.*` (keeping `!.env.example`) to your `.gitignore` file so secret keys are never accidentally committed to GitHub.',
    });
  }
  if (hasWebServer && !hasRateLimiter) {
    findings.push({
      id: 'MISSING_RATE_LIMIT',
      severity: 'MEDIUM',
      penalty: 10,
      title: 'Web server detected without obvious rate-limiting protection',
      file: '(project)',
      line: 0,
      fixPrompt:
        'Add rate limiting middleware (e.g., express-rate-limit or Redis Token Bucket) to all public and AI-calling API endpoints to prevent abuse and surprise API bills.',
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
    root: `https://github.com/${owner}/${repo} (code-only mode)`,
    filesScanned,
    score,
    verdict,
    findings,
  };
}

/**
 * Hybrid GitHub repo scanner:
 * - Small repos (<= 25 MB): fast 1-request tarball download + full local scan.
 * - Huge repos (> 25 MB): automatically switches to code-only Trees API + raw file fetch
 *   so 150 MB of images/videos are completely skipped!
 */
export async function scanGitHubRepo(rawUrl, fetchImpl = fetch) {
  const { owner, repo, tarballUrl } = parseGitHubRepoUrl(rawUrl);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vibeguard-gh-'));
  const headers = {
    'User-Agent': 'VibeGuard-Auditor/0.2',
    Accept: 'application/vnd.github+json',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  try {
    let defaultBranch = 'main';
    let repoSizeBytes = 0;

    const metaRes = await fetchImpl(`https://api.github.com/repos/${owner}/${repo}`, {
      headers,
      signal: AbortSignal.timeout(10_000),
    });
    if (metaRes.status === 404) {
      throw new Error(`Repository ${owner}/${repo} not found (or it is private).`);
    }
    if (metaRes.status === 403 || metaRes.status === 429) {
      throw new Error('GitHub API rate limit reached. Try again in a few minutes.');
    }
    if (metaRes.ok) {
      const meta = await metaRes.json();
      defaultBranch = meta?.default_branch || 'main';
      repoSizeBytes = Number(meta?.size || 0) * 1024;
    }

    // Automatically skip heavy binary/media downloads for large repos!
    if (repoSizeBytes > MAX_ARCHIVE_BYTES) {
      return await scanLargeRepoCodeOnly(owner, repo, defaultBranch, headers, fetchImpl);
    }

    const res = await fetchImpl(tarballUrl, {
      headers,
      redirect: 'follow',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    if (res.status === 404) {
      throw new Error(`Repository ${owner}/${repo} not found (or it is private).`);
    }
    if (res.status === 403 || res.status === 429) {
      throw new Error('GitHub API rate limit reached. Try again in a few minutes.');
    }
    if (!res.ok) {
      throw new Error(`GitHub download failed with HTTP ${res.status}.`);
    }

    const arrayBuf = await res.arrayBuffer();
    if (arrayBuf.byteLength > MAX_ARCHIVE_BYTES) {
      return await scanLargeRepoCodeOnly(owner, repo, defaultBranch, headers, fetchImpl);
    }

    const tarPath = path.join(tmpDir, 'repo.tar.gz');
    const extractDir = path.join(tmpDir, 'src');
    fs.writeFileSync(tarPath, Buffer.from(arrayBuf));
    fs.mkdirSync(extractDir, { recursive: true });

    execFileSync('tar', ['-xzf', tarPath, '-C', extractDir, '--strip-components=1'], {
      stdio: 'pipe',
      timeout: 30_000,
    });

    const report = scanProject(extractDir);
    return { ...report, root: `https://github.com/${owner}/${repo}` };
  } catch (err) {
    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
      throw new Error('Scan timed out. GitHub may be responding slowly — please retry.');
    }
    throw err;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
