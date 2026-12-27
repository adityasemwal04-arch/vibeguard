import { scanProject } from './scanner.js';

const target = process.argv[2] || '.';
const report = scanProject(target);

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
