import {createPrivateKey,createPublicKey,generateKeyPairSync,sign} from 'node:crypto';
import {existsSync,readFileSync,writeFileSync} from 'node:fs';
import path from 'node:path';

export function loadIdentity(directory) {
  let pem = process.env.HOME_IDENTITY_PEM ? process.env.HOME_IDENTITY_PEM.replace(/\\n/g, '\n').trim() : '';
  if (!pem) {
    const file = path.join(directory, 'home-identity.pem');
    if (!existsSync(file)) {
      const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
      writeFileSync(file, pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' });
    }
    pem = readFileSync(file, 'utf8');
  }
  const key = createPrivateKey(pem);
  return {
    publicKey: createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64'),
    appLink(origin, invite = '') {
      if (!origin) return '';
      const payload = Buffer.from(JSON.stringify({
        url: origin,
        invite,
        expires: Math.floor(Date.now() / 1000) + 604800
      })).toString('base64url');
      const signature = sign('RSA-SHA256', Buffer.from(payload), key).toString('base64url');
      return 'ourstage://open?payload=' + payload + '&signature=' + signature;
    }
  };
}
