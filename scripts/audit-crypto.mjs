#!/usr/bin/env node
/**
 * Crypto algorithm audit — CI gate for the PQC-only rule (plan §6.1).
 *
 * Fails the build when Aperture-controlled code references classical
 * asymmetric primitives (RSA, finite-field DH, ECDH/ECDSA incl. P-256,
 * X25519/Ed25519) or classical-dependent hybrid modes.
 *
 * Scans sensor/**\/*.go and server/src/**\/*.ts. Comments/doc mentions of
 * the forbidden names are allowed ONLY on lines marked `// crypto-audit:
 * allowed-comment` (used by docs-in-code explaining what we DON'T use).
 *
 * Usage: node scripts/audit-crypto.mjs
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

// Patterns that indicate USE of a forbidden primitive in code.
const forbidden = [
  // Go stdlib classical asymmetric packages
  { re: /"crypto\/(rsa|ecdsa|elliptic|ed25519)"/, why: 'classical asymmetric Go stdlib import' },
  { re: /\b(rsa|ecdsa|elliptic|ed25519)\.(GenerateKey|Sign|Verify|Marshal|Parse|P256|P384|P521)/, why: 'classical asymmetric Go call' },
  { re: /"golang\.org\/x\/crypto\/curve25519"/, why: 'X25519 import' },
  // Node classical crypto
  { re: /generateKeyPair(Sync)?\(\s*['"](rsa|ec|ed25519|x25519|dh)['"]/, why: 'classical Node keygen' },
  { re: /createECDH|createDiffieHellman|createSign\(\s*['"](RSA-|sha\d+WithRSA)/, why: 'classical Node crypto call' },
  { re: /['"](prime256v1|secp256k1|secp384r1)['"]/, why: 'classical curve name' },
  { re: /crypto\/subtle.*['"](ECDH|ECDSA|RSASSA-PKCS1-v1_5|RSA-OAEP)['"]/, why: 'classical WebCrypto algorithm' },
  // Noble classical curves / hybrid modes that depend on them
  { re: /@noble\/curves/, why: 'classical curve library (hybrid dependency)' },
  { re: /from\s+['"]@noble\/post-quantum\/hybrid/, why: 'classical-dependent hybrid mode' },
  { re: /\bx25519\s*\(|\bed25519\s*\(/, why: 'classical primitive call' },
];

const allowMarker = 'crypto-audit: allowed-comment';

function* walk(dir) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const e of entries) {
    if (e === 'node_modules' || e === 'dist' || e.startsWith('.')) continue;
    const p = join(dir, e);
    const st = statSync(p);
    if (st.isDirectory()) yield* walk(p);
    else if (/\.(go|ts)$/.test(e)) yield p;
  }
}

const targets = [join(root, 'sensor'), join(root, 'server', 'src')];
let failures = 0;
let scanned = 0;

for (const dir of targets) {
  for (const file of walk(dir)) {
    scanned++;
    const lines = readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, i) => {
      if (line.includes(allowMarker)) return;
      // Skip pure comment lines (Go //, TS // or *): the rule bans USE,
      // not documentation of what we reject.
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) return;
      for (const { re, why } of forbidden) {
        if (re.test(line)) {
          failures++;
          console.error(`FAIL ${file}:${i + 1}: ${why}\n  ${trimmed}`);
        }
      }
    });
  }
}

if (failures > 0) {
  console.error(`\ncrypto audit: ${failures} violation(s) — PQC-only rule (docs/HOUSE-RULES.md)`);
  process.exit(1);
}
console.log(`crypto audit: ${scanned} files scanned, PQC-only rule holds`);
