import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIRS = new Set(['node_modules', '.git', 'data', 'uploads', 'backups', 'tests']);
const SCAN_EXTS = new Set(['.js', '.mjs', '.cjs', '.html', '.css', '.sql', '.json', '.env', '.example']);

const RULES = [
  { id: 'xss-innerhtml', severity: 'high', pattern: /\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/, message: 'Unsafe DOM HTML injection sink detected' },
  { id: 'xss-docwrite', severity: 'high', pattern: /\bdocument\.write(?:ln)?\b/, message: 'document.write detected' },
  { id: 'rce-eval', severity: 'high', pattern: /\beval\s*\(|\bnew\s+Function\b/, message: 'Dynamic code execution sink detected' },
  { id: 'rce-child-process', severity: 'high', pattern: /child_process/, message: 'child_process usage detected (verify command injection safety)' },
  { id: 'inline-event', severity: 'medium', pattern: /\son(?:click|load|error|mouseover|submit|change|input)\s*=/i, message: 'Inline HTML event handler violates strict CSP' },
  { id: 'inline-script', severity: 'medium', pattern: /<script(?![^>]*\bsrc=)[^>]*>/i, message: 'Inline <script> tag violates strict CSP' },
  { id: 'hardcoded-secret', severity: 'high', pattern: /(?:-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{20,})/, message: 'Potential hardcoded secret or private key' },
  { id: 'sql-interp', severity: 'high', pattern: /`[^`]*(?:SELECT\s+[^`]*\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)[^`]*\$\{/i, message: 'Possible SQL string interpolation inside template literal' },
  { id: 'xss-protection-hdr', severity: 'low', pattern: /X-XSS-Protection/i, message: 'Deprecated X-XSS-Protection header detected' },
];

const findings = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    const rel = path.relative(ROOT, full).replace(/\\/g, '/');
    if (rel === 'scripts/security-scan.mjs') continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (!SCAN_EXTS.has(ext) && entry.name !== '.env.example') continue;

    const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
    lines.forEach((line, idx) => {
      for (const rule of RULES) {
        if (rule.pattern.test(line)) {
          findings.push({
            rule: rule.id,
            severity: rule.severity,
            file: rel,
            line: idx + 1,
            message: rule.message,
          });
        }
      }
    });
  }
}

walk(ROOT);

if (findings.length === 0) {
  console.log('SAST & secret scan passed: 0 findings across scanned source files.');
  process.exit(0);
}

console.error(`SAST & secret scan reported ${findings.length} finding(s):`);
for (const f of findings) {
  console.error(`  [${f.severity.toUpperCase()}] ${f.rule} — ${f.file}:${f.line} — ${f.message}`);
}
process.exit(1);
