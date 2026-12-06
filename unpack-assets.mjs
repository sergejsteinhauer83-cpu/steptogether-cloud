import {existsSync,mkdirSync,readFileSync,writeFileSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {gunzipSync} from 'node:zlib';

const base = path.dirname(fileURLToPath(import.meta.url));

export function ensureAssetsUnpacked() {
  const packPath = path.join(base, 'assets.pack');
  if (!existsSync(packPath)) return;
  if (existsSync(path.join(base, 'public', 'owner.html')) && existsSync(path.join(base, 'StepTogether.apk'))) return;
  const raw = gunzipSync(readFileSync(packPath));
  const entries = JSON.parse(raw.toString('utf8'));
  for (const [relPath, b64] of Object.entries(entries)) {
    const dest = path.join(base, relPath);
    mkdirSync(path.dirname(dest), { recursive: true });
    writeFileSync(dest, Buffer.from(b64, 'base64'));
  }
}

if (process.argv[1] && import.meta.url === new URL('file:///' + path.resolve(process.argv[1]).replace(/\\/g, '/')).href) {
  ensureAssetsUnpacked();
  console.log('Assets unpacked successfully.');
}
