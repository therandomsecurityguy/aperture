/**
 * aperture-server CLI (Phase 0): capture keygen + contract validation.
 * serve/ingest/findings land in Phase 1.
 */
import { readFileSync } from 'node:fs';
import { generateCaptureKey } from '../crypto/seal.js';
import { IngestBatchSchema } from '../schema/events.js';

function usage(): void {
  process.stderr.write(`aperture-server — agentic security observability (Phase 0)

Usage:
  aperture-server capture keygen        generate an ML-KEM-1024 capture keypair
  aperture-server validate <batch.json> validate an ingest batch against schema v1
`);
}

function b64(u8: Uint8Array): string {
  return Buffer.from(u8).toString('base64');
}

function main(): void {
  const [cmd, sub, ...rest] = process.argv.slice(2);
  if (cmd === 'capture' && sub === 'keygen') {
    const kp = generateCaptureKey();
    console.log('# ML-KEM-1024 capture keypair (FIPS 203).');
    console.log('# PRIVATE SEED: store ONLY in an authorized vault. Never on endpoints, never in git.');
    console.log(`APERTURE_CAPTURE_PUBLIC_KEY=${b64(kp.publicKey)}`);
    console.log(`APERTURE_CAPTURE_PRIVATE_SEED=${b64(kp.privateSeed)}`);
    return;
  }
  if (cmd === 'validate' && sub) {
    const raw: unknown = JSON.parse(readFileSync(sub, 'utf8'));
    const result = IngestBatchSchema.safeParse(raw);
    if (!result.success) {
      console.error(`invalid: ${sub}`);
      for (const issue of result.error.issues) {
        console.error(`  ${issue.path.join('.')}: ${issue.message}`);
      }
      process.exit(1);
    }
    console.log(`ok: ${sub} (${result.data.sessions.length} sessions, schema v${result.data.schemaVersion})`);
    void rest;
    return;
  }
  usage();
  process.exit(2);
}

main();
