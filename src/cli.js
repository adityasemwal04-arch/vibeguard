import fs from 'node:fs';
import { scanProject } from './scanner.js';

const args = process.argv.slice(2);
let target = '.';
let jsonMode = false;
let failUnder = null;

for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--json') {
    jsonMode = true;
  } else if (arg === '--fail-under' && args[i + 1] !== undefined) {
    failUnder = Number(args[i + 1]);
    i += 1;
  } else if (!arg.startsWith('--')) {
    target = arg;
  }
}

const report = scanProject(target);

if (jsonMode) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`\nVibeGuard Pre-Launch Audit — ${report.root}`);
  console.log('='.repeat(60));
  console.log(`Files scanned : ${report.filesScanned}`);
  console.log(`Launch Score  : ${report.score} / 100`);
  console.log(`Verdict       : ${report.verdict}`);
  console.log('-'.repeat(60));

  if (report.findings.length === 0) {
    console.log('No issues detected. Safe baseline for launch!');
  } else {
    for (const f of report.findings) {
      const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      console.log(`[${f.severity}] ${f.title} (${loc})`);
      console.log(`  Fix prompt: "${f.fixPrompt}"\n`);
    }
  }
}

// Write a clean Markdown summary when running inside GitHub Actions.
if (process.env.GITHUB_STEP_SUMMARY) {
  const lines = [
    `## VibeGuard Security Audit: **${report.score} / 100** (\`${report.verdict}\`)`,
    '',
    `- **Files scanned:** ${report.filesScanned}`,
    `- **Findings:** ${report.findings.length}`,
    '',
  ];
  if (report.findings.length === 0) {
    lines.push('No issues detected. Safe baseline for launch.');
  } else {
    lines.push('| Severity | Issue | Location | Fix Prompt |');
    lines.push('| :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      lines.push(`| **${f.severity}** | ${f.title} | \`${loc}\` | ${f.fixPrompt} |`);
    }
  }
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${lines.join('\n')}\n`, 'utf8');
}

if (failUnder !== null && !Number.isNaN(failUnder) && report.score < failUnder) {
  console.error(`\n[VibeGuard CI] Failed: score ${report.score} is below --fail-under ${failUnder}`);
  process.exit(1);
}
