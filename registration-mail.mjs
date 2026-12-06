import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const maxAttempts = 3;
const dailyLimit = 25;
const retryDelay = 300;
const addressPattern = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

export function initRegistrationMail(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS registration_mail (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      next_attempt INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      sent_at INTEGER
    );
    CREATE TRIGGER IF NOT EXISTS queue_registration_mail
    AFTER INSERT ON users
    WHEN lower(NEW.email) NOT LIKE '%@invite.local'
    BEGIN
      INSERT INTO registration_mail(user_id, created_at, next_attempt)
      VALUES (NEW.id, unixepoch(), unixepoch());
    END;
  `);
}

export async function deliverRegistrationMail(db, transport, sender, now = Math.floor(Date.now()/1000)) {
  const today = Math.floor(now / 86400) * 86400;
  const sentToday = db.prepare('SELECT count(*) AS n FROM registration_mail WHERE sent_at >= ?').get(today).n;
  if (sentToday >= dailyLimit) return 'idle';
  const job = db.prepare(`
    UPDATE registration_mail SET attempts=attempts+1,next_attempt=?
    WHERE user_id = (
      SELECT user_id FROM registration_mail
      WHERE sent_at IS NULL AND attempts < ? AND next_attempt <= ?
      ORDER BY created_at,user_id LIMIT 1
    ) RETURNING user_id,attempts
  `).get(now + retryDelay, maxAttempts, now);
  if (!job) return 'idle';
  const user = db.prepare('SELECT email FROM users WHERE id=?').get(job.user_id);
  if (!user || !addressPattern.test(user.email)) {
    db.prepare('UPDATE registration_mail SET attempts=? WHERE user_id=?').run(maxAttempts, job.user_id);
    return 'skipped';
  }
  try {
    await transport.sendMail({
      from: { name: 'StepTogether', address: sender },
      to: { address: user.email },
      subject: 'Добро пожаловать в StepTogether!',
      text: 'Вы успешно зарегистрировались в StepTogether. Ваш кабинет готов.\n\nВойдите с почтой и паролем, которые указали при регистрации.'
    });
  } catch {
    return 'retry';
  }
  db.prepare('UPDATE registration_mail SET sent_at=? WHERE user_id=?').run(now, job.user_id);
  return 'sent';
}

async function createMailTransport(sender, password) {
  if (!addressPattern.test(sender) || !password) throw new Error('Sender configuration is invalid');
  const { default: nodemailer } = await import('nodemailer');
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user: sender, pass: password.replace(/\s/g,'') },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000
  });
}

export async function sendConfiguredMail({ directory = path.join(root, 'data'), to, subject, text }) {
  if (!addressPattern.test(String(to || ''))) throw new Error('Invalid recipient');
  const configPath = path.join(directory, 'registration-mail.local.json');
  let raw;
  try { raw = readFileSync(configPath, 'utf8'); }
  catch (error) {
    if (error.code === 'ENOENT') return { configured: false, sent: false };
    throw error;
  }
  const config = JSON.parse(raw.replace(/^\uFEFF/, ''));
  const transport = await createMailTransport(config.sender, decryptPassword(config.secret));
  await transport.sendMail({
    from: { name: 'StepTogether', address: config.sender },
    to: { address: to },
    subject,
    text
  });
  return { configured: true, sent: true };
}

function decryptPassword(value) {
  const command = [
    '$value = ConvertTo-SecureString ([Console]::In.ReadToEnd())',
    '$handle = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($value)',
    'try { [Console]::Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($handle)) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($handle) }'
  ].join('; ');
  return execFileSync('powershell.exe', ['-NoProfile','-NonInteractive','-Command',command], {
    input: value, encoding: 'utf8', windowsHide: true, timeout: 5000, stdio: ['pipe','pipe','pipe']
  });
}

export function startRegistrationMail(db, { directory = path.join(root,'data'), standalone = false } = {}) {
  initRegistrationMail(db);
  const configPath = path.join(directory,'registration-mail.local.json');
  let active = false;
  let savedConfig = '';
  let sender;
  let transport;
  let reportedError = false;
  let unreachable = 0;
  const poll = async () => {
    if (active) return;
    active = true;
    try {
      if (standalone) {
        try {
          const health = await fetch('http://127.0.0.1:8790/api/health', { signal: AbortSignal.timeout(3000) });
          unreachable = health.ok ? 0 : unreachable + 1;
        } catch { unreachable++; }
        if (unreachable >= 3) { clearInterval(timer); db.close(); return; }
        if (unreachable) return;
      }
      let raw;
      try { raw = readFileSync(configPath, 'utf8'); }
      catch (error) { if (error.code === 'ENOENT') return; throw error; }
      if (raw !== savedConfig) {
        const config = JSON.parse(raw.replace(/^\uFEFF/, ''));
        transport = await createMailTransport(config.sender, decryptPassword(config.secret));
        sender = config.sender;
        savedConfig = raw;
      }
      const result = await deliverRegistrationMail(db, transport, sender);
      if (result !== 'retry') reportedError = false;
      else if (!reportedError) {
        reportedError = true;
        console.error('Our Stage could not deliver a registration notice. A retry is scheduled.');
      }
    } catch {
      if (!reportedError) {
        reportedError = true;
        console.error('Our Stage could not start registration email delivery.');
      }
    } finally { active = false; }
  };
  const timer = setInterval(poll, 15000);
  if (!standalone) timer.unref();
  void poll();
  return () => clearInterval(timer);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const directory = path.join(root,'data');
  if (process.argv.includes('--verify')) {
    try {
      const input = [];
      for await (const chunk of process.stdin) input.push(chunk);
      const { sender, secret } = JSON.parse(Buffer.concat(input).toString('utf8'));
      const transport = await createMailTransport(sender, decryptPassword(secret));
      await transport.verify();
      console.log('Mail connection verified. No email was sent.');
    } catch {
      console.error('Could not authenticate the mail sender. Check the address and the app password.');
      process.exitCode = 1;
    }
  } else {
    const db = new DatabaseSync(path.join(directory,'our-stage.sqlite'));
    db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (process.argv.includes('--prepare')) {
      const alreadyPrepared = db.prepare("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='queue_registration_mail'").get();
      db.exec('BEGIN IMMEDIATE');
      try {
        initRegistrationMail(db);
        if (!alreadyPrepared && process.argv.includes('--include-existing')) {
          db.exec(`INSERT OR IGNORE INTO registration_mail(user_id,created_at,next_attempt)
            SELECT id,unixepoch(),unixepoch() FROM users WHERE lower(email) NOT LIKE '%@invite.local'`);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      console.log('Registration email queue is ready.');
      db.close();
    } else {
      startRegistrationMail(db, { standalone: true });
    }
  }
}
