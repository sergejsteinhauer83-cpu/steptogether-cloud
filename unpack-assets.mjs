import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';

const base = path.dirname(fileURLToPath(import.meta.url));

export function ensureAssetsUnpacked(force = false) {
  const packPath = path.join(base, 'assets.pack');
  if (!existsSync(packPath)) return;
  const packBuf = readFileSync(packPath);
  const packHash = createHash('sha256').update(packBuf).digest('hex');
  const stampPath = path.join(base, '.assets.sha');
  if (
    !force &&
    existsSync(stampPath) &&
    readFileSync(stampPath, 'utf8').trim() === packHash &&
    existsSync(path.join(base, 'public', 'owner.html')) &&
    existsSync(path.join(base, 'public', 'legal.html')) &&
    existsSync(path.join(base, 'StepTogether.apk')) &&
    existsSync(path.join(base, 'StepTogether_Owner.apk')) &&
    existsSync(path.join(base, 'StepTogether_Owner_Mac.zip'))
  ) {
    return;
  }
  const raw = gunzipSync(packBuf);
  const entries = JSON.parse(raw.toString('utf8'));
  for (const [relPath, b64] of Object.entries(entries)) {
    const dest = path.join(base, relPath);
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, Buffer.from(b64, 'base64'));
  }
  writeFileSync(stampPath, packHash);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  ensureAssetsUnpacked(true);
  console.log('Assets unpacked successfully.');
}
