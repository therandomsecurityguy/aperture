// Cross-language PQC interop harness (CI gate).
//
// 1. Generates fixed-seed ML-KEM-1024 + ML-DSA-65/87 vectors with the Go
//    sensor (stdlib crypto/mlkem + crypto/mldsa) → contract/pqc-vectors.json
//    (committed; regenerate with --write).
// 2. Verifies every vector with the TS server (@noble/post-quantum):
//    - Go seal → TS open (both directions)
//    - Go signature → TS verify (deterministic ML-DSA must byte-match)
//    - TS seal → Go open (via the sensor's `seal-open` test hook)
//
// Usage:
//   node scripts/interop.mjs           # verify committed vectors
//   node scripts/interop.mjs --write   # regenerate vectors from Go, then verify
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const vectorsPath = join(root, 'contract', 'pqc-vectors.json');

if (process.argv.includes('--write')) {
  console.log('regenerating contract/pqc-vectors.json from Go stdlib…');
  const out = execFileSync('go', ['run', './cmd/gen-vectors'], {
    cwd: join(root, 'sensor'),
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  writeFileSync(vectorsPath, out);
}

const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'));

// TS side: import from the server's built sources via tsx-free dynamic import
// of the compiled-free path — run through tsx for TS support.
const tsCheck = `
import { readFileSync } from 'node:fs';
import { open, seal } from './src/crypto/seal.ts';
import { sign, verify } from './src/crypto/sign.ts';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const v = JSON.parse(readFileSync(process.argv[1], 'utf8'));
const b64 = (s) => Uint8Array.from(Buffer.from(s, 'base64'));
const enc = (u8) => Buffer.from(u8).toString('base64');
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));
let failures = 0;
const check = (name, ok) => { if (!ok) { failures++; console.error('FAIL: ' + name); } else console.log('ok: ' + name); };

// Deterministic keygen from seed must match Go's public key.
const pub = ml_kem1024.keygen(b64(v.kem.privateSeedB64)).publicKey;
check('ML-KEM-1024 seed→public matches Go', eq(pub, b64(v.kem.publicKeyB64)));

// Go-sealed blob opens on TS.
const pt = open(b64(v.kem.privateSeedB64), b64(v.kem.sealedB64));
check('Go seal → TS open', eq(pt, b64(v.kem.plaintextB64)));

// TS-sealed blob for Go to open (printed for the harness).
const tsBlob = seal(b64(v.kem.publicKeyB64), b64(v.kem.plaintextB64));

// ML-DSA: deterministic signatures must byte-match Go, and verify.
for (const p of [65, 87]) {
  const d = v.dsa[String(p)];
  const msg = b64(d.messageB64);
  const sig = sign(p, b64(d.privateSeedB64), msg);
  check('ML-DSA-' + p + ' deterministic sig matches Go', eq(sig, b64(d.signatureB64)));
  check('ML-DSA-' + p + ' Go sig verifies on TS', verify(p, b64(d.publicKeyB64), msg, b64(d.signatureB64)));
  const bad = Uint8Array.from(b64(d.signatureB64)); bad[0] ^= 0xff;
  check('ML-DSA-' + p + ' tampered sig rejected', !verify(p, b64(d.publicKeyB64), msg, bad));
}

console.log('TS_SEALED_B64=' + enc(tsBlob));
if (failures > 0) process.exit(1);
`;

const tsOut = execFileSync(
  'npx',
  ['tsx', '--eval', tsCheck, vectorsPath],
  { cwd: join(root, 'server'), encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
);
process.stdout.write(tsOut);

const m = tsOut.match(/TS_SEALED_B64=(\S+)/);
if (!m) {
  console.error('FAIL: TS did not emit a sealed blob');
  process.exit(1);
}

// Go opens the TS-sealed blob.
const goOut = execFileSync('go', ['run', './cmd/gen-vectors', '--open', m[1]], {
  cwd: join(root, 'sensor'),
  encoding: 'utf8',
  maxBuffer: 16 * 1024 * 1024,
});
process.stdout.write(goOut);
console.log('interop: all cross-language PQC checks passed');
