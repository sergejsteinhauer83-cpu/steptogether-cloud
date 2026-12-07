import {randomUUID} from 'node:crypto';

const TABLES = [
  { local: 'platform_settings', remote: 'st_platform_settings', pk: 'key', cols: ['key', 'value'] },
  { local: 'push_config', remote: 'st_push_config', pk: 'key', cols: ['key', 'value'] },
  { local: 'push_sent_log', remote: 'st_push_sent_log', pk: 'dedup_key', cols: ['dedup_key', 'sent_at'] },
  { local: 'users', remote: 'st_users', pk: 'id', cols: ['id', 'email', 'name', 'salt', 'password_hash', 'base_role', 'created_at'] },
  { local: 'coach_subscriptions', remote: 'st_coach_subscriptions', pk: 'user_id', cols: ['user_id', 'status', 'expires_at', 'note', 'updated_at'] },
  { local: 'sessions', remote: 'st_sessions', pk: 'hash', cols: ['hash', 'user_id', 'expires'] },
  { local: 'password_resets', remote: 'st_password_resets', pk: 'hash', cols: ['hash', 'user_id', 'expires', 'used'] },
  { local: 'native_bio_tokens', remote: 'st_native_bio_tokens', pk: 'hash', cols: ['hash', 'user_id', 'created_at'] },
  { local: 'passkeys', remote: 'st_passkeys', pk: 'id', cols: ['id', 'user_id', 'rp_id', 'public_key', 'alg', 'counter', 'label', 'created_at'] },
  { local: 'push_subscriptions', remote: 'st_push_subscriptions', pk: 'endpoint', cols: ['endpoint', 'user_id', 'p256dh', 'auth', 'lang', 'user_agent', 'updated_at'] },
  { local: 'groups', remote: 'st_groups', pk: 'id', cols: ['id', 'owner_id', 'name', 'chat_policy'] },
  { local: 'memberships', remote: 'st_memberships', pk: 'id', cols: ['id', 'user_id', 'group_id', 'role', 'child', 'permissions', 'details'] },
  { local: 'invites', remote: 'st_invites', pk: 'hash', cols: ['hash', 'group_id', 'role', 'revoked', 'token', 'child_id'] },
  { local: 'events', remote: 'st_events', pk: 'id', cols: ['id', 'group_id', 'author_id', 'title', 'type', 'date', 'start', 'end', 'details'] },
  { local: 'annotations', remote: 'st_annotations', pk: 'id', cols: ['id', 'kind', 'group_id', 'author_id', 'value'] },
  { local: 'group_media', remote: 'st_group_media', pk: 'id', cols: ['id', 'group_id', 'author_id', 'author_name', 'kind', 'title', 'note', 'filename', 'mime', 'size', 'storage_name', 'created_at'] },
  { local: 'preferences', remote: 'st_preferences', pk: 'user_id', cols: ['user_id', 'value'] },
  { local: 'user_appearance', remote: 'st_user_appearance', pk: 'user_id', cols: ['user_id', 'theme'] },
  {
    local: 'user_photos',
    remote: 'st_user_photos',
    pk: 'photo_key',
    cols: ['photo_key', 'mime', 'data', 'updated_at'],
    toRemote: (row) => ({
      photo_key: row.photo_key,
      mime: row.mime,
      data_b64: Buffer.from(row.data).toString('base64'),
      updated_at: row.updated_at
    }),
    fromRemote: (row) => [
      row.photo_key,
      row.mime,
      Buffer.from(row.data_b64 || '', 'base64'),
      row.updated_at ?? 0
    ]
  },
  { local: 'downloads', remote: 'st_downloads', pk: 'id', cols: ['id', 'kind', 'user_agent', 'created_at'] }
];

const TABLE_MAP = new Map(TABLES.map((t, idx) => [t.local, { ...t, order: idx }]));
const MEDIA_BUCKET = 'steptogether-media';

export function initCloudSchema(db) {
  if (!db.prepare('PRAGMA table_info(users)').all().some(x => x.name === 'created_at')) {
    db.exec('ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS coach_subscriptions (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'trial',
      expires_at INTEGER,
      note TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS downloads (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL DEFAULT 'apk',
      user_agent TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS dirty_sync (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      tbl TEXT NOT NULL,
      op TEXT NOT NULL,
      pk TEXT NOT NULL
    );
  `);
}

export function ensureDefaultSettings(db) {
  const defaults = [
    ['default_trial_days', '14'],
    ['price_label', '9,99 € / месяц'],
    ['payment_contact', 'Для активации или продления подписки администратора свяжитесь с владельцем платформы StepTogether.']
  ];
  const stmt = db.prepare('INSERT OR IGNORE INTO platform_settings(key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) stmt.run(k, v);
}

export function installSyncTriggers(db) {
  for (const t of TABLES) {
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS sync_ins_${t.local} AFTER INSERT ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'upsert', NEW.${t.pk}); END;
      CREATE TRIGGER IF NOT EXISTS sync_upd_${t.local} AFTER UPDATE ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'upsert', NEW.${t.pk}); END;
      CREATE TRIGGER IF NOT EXISTS sync_del_${t.local} AFTER DELETE ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'delete', OLD.${t.pk}); END;
    `);
  }
}

function makeHeaders(supabaseKey, extra = {}) {
  const h = { apikey: supabaseKey, ...extra };
  if (supabaseKey.startsWith('eyJ')) {
    h.Authorization = `Bearer ${supabaseKey}`;
  }
  return h;
}

export function createSupabaseSync(db, {
  supabaseUrl = (process.env.SUPABASE_URL || '').replace(/\/+$/, ''),
  supabaseKey = (process.env.SUPABASE_SERVICE_KEY || '').trim()
} = {}) {
  const enabled = Boolean(supabaseUrl && supabaseKey);
  let flushing = false;

  async function bootstrap() {
    if (!enabled) {
      ensureDefaultSettings(db);
      installSyncTriggers(db);
      db.exec('DELETE FROM dirty_sync');
      return { enabled: false };
    }

    const fetched = await Promise.all(
      TABLES.map(async (t) => {
        const res = await fetch(`${supabaseUrl}/rest/v1/${t.remote}?select=*&limit=10000`, {
          headers: makeHeaders(supabaseKey, { Accept: 'application/json' }),
          signal: AbortSignal.timeout(20000)
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => '');
          throw new Error(`Supabase bootstrap failed on ${t.remote}: HTTP ${res.status} ${errText}`);
        }
        const rows = await res.json();
        return { t, rows: Array.isArray(rows) ? rows : [] };
      })
    );

    db.exec('PRAGMA foreign_keys = OFF');
    try {
      db.exec('BEGIN IMMEDIATE');
      try {
        for (const { t, rows } of fetched) {
          if (rows.length > 0) {
            const colsSql = t.cols.map(c => `"${c}"`).join(',');
            const placeholders = t.cols.map(() => '?').join(',');
            const insert = db.prepare(`INSERT OR REPLACE INTO ${t.local}(${colsSql}) VALUES (${placeholders})`);
            for (const r of rows) {
              const vals = t.fromRemote ? t.fromRemote(r) : t.cols.map(c => r[c] ?? null);
              insert.run(...vals);
            }
          }
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    } finally {
      db.exec('PRAGMA foreign_keys = ON');
    }

    installSyncTriggers(db);
    ensureDefaultSettings(db);
    await flush();
    return { enabled: true };
  }

  async function flush() {
    if (!enabled) {
      db.exec('DELETE FROM dirty_sync');
      return;
    }
    if (flushing) return;
    flushing = true;
    try {
      const entries = db.prepare('SELECT seq, tbl, op, pk FROM dirty_sync ORDER BY seq ASC LIMIT 500').all();
      if (!entries.length) return;
      const maxSeq = entries[entries.length - 1].seq;

      const latest = new Map();
      for (const e of entries) {
        latest.set(`${e.tbl}:${e.pk}`, e);
      }

      const upsertsByTable = new Map();
      const deletes = [];
      for (const e of latest.values()) {
        const meta = TABLE_MAP.get(e.tbl);
        if (!meta) continue;
        if (e.op === 'delete') {
          deletes.push({ meta, pk: e.pk });
        } else {
          const row = db.prepare(`SELECT * FROM ${meta.local} WHERE "${meta.pk}" = ?`).get(e.pk);
          if (row) {
            if (!upsertsByTable.has(meta.local)) upsertsByTable.set(meta.local, { meta, rows: [] });
            let clean;
            if (meta.toRemote) {
              clean = meta.toRemote(row);
            } else {
              clean = {};
              for (const c of meta.cols) clean[c] = row[c] ?? null;
            }
            upsertsByTable.get(meta.local).rows.push(clean);
          } else {
            deletes.push({ meta, pk: e.pk });
          }
        }
      }

      const sortedUpserts = [...upsertsByTable.values()].sort((a, b) => a.meta.order - b.meta.order);
      for (const group of sortedUpserts) {
        const res = await fetch(`${supabaseUrl}/rest/v1/${group.meta.remote}?on_conflict=${group.meta.pk}`, {
          method: 'POST',
          headers: makeHeaders(supabaseKey, {
            'Content-Type': 'application/json',
            'Prefer': 'resolution=merge-duplicates,return=minimal'
          }),
          body: JSON.stringify(group.rows),
          signal: AbortSignal.timeout(15000)
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => '');
          throw new Error(`Supabase upsert failed on ${group.meta.remote}: HTTP ${res.status} ${errText}`);
        }
      }

      deletes.sort((a, b) => b.meta.order - a.meta.order);
      for (const item of deletes) {
        const res = await fetch(`${supabaseUrl}/rest/v1/${item.meta.remote}?${item.meta.pk}=eq.${encodeURIComponent(item.pk)}`, {
          method: 'DELETE',
          headers: makeHeaders(supabaseKey, { 'Prefer': 'return=minimal' }),
          signal: AbortSignal.timeout(10000)
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => '');
          throw new Error(`Supabase delete failed on ${item.meta.remote}: HTTP ${res.status} ${errText}`);
        }
      }

      db.prepare('DELETE FROM dirty_sync WHERE seq <= ?').run(maxSeq);
    } catch (err) {
      console.error('Supabase sync retry scheduled:', err.message);
    } finally {
      flushing = false;
    }
  }

  async function uploadMedia(storageName, mime, buf) {
    if (!enabled || !storageName || !buf) return;
    try {
      await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(storageName)}`, {
        method: 'POST',
        headers: makeHeaders(supabaseKey, {
          'Content-Type': mime || 'application/octet-stream',
          'x-upsert': 'true'
        }),
        body: buf,
        signal: AbortSignal.timeout(30000)
      });
    } catch (err) {
      console.error('Media cloud backup warning:', err.message);
    }
  }

  async function downloadMedia(storageName) {
    if (!enabled || !storageName) return null;
    try {
      const res = await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(storageName)}`, {
        headers: makeHeaders(supabaseKey),
        signal: AbortSignal.timeout(30000)
      });
      if (!res.ok) return null;
      return Buffer.from(await res.arrayBuffer());
    } catch {
      return null;
    }
  }

  async function deleteMedia(storageNames) {
    if (!enabled) return;
    const list = (Array.isArray(storageNames) ? storageNames : [storageNames]).filter(Boolean);
    for (const name of list) {
      try {
        await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(name)}`, {
          method: 'DELETE',
          headers: makeHeaders(supabaseKey),
          signal: AbortSignal.timeout(10000)
        });
      } catch {}
    }
  }

  return { enabled, bootstrap, flush, uploadMedia, downloadMedia, deleteMedia };
}

export function getSetting(db, key, fallback = '') {
  return db.prepare('SELECT value FROM platform_settings WHERE key = ?').get(key)?.value ?? fallback;
}

export function createInitialCoachSubscription(db, userId) {
  const daysRaw = Number(getSetting(db, 'default_trial_days', '14'));
  const days = Number.isFinite(daysRaw) && daysRaw >= 0 ? daysRaw : 14;
  const now = Date.now();
  if (days === 0) {
    db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, 'blocked', now, 'Ожидает оплаты', now);
  } else {
    const expires = now + Math.round(days * 86400 * 1000);
    db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, 'trial', expires, `Пробный период (${days} дн.)`, now);
  }
}

export function getPublicSubscriptionPlan(db) {
  const daysRaw = Number(getSetting(db, 'default_trial_days', '14'));
  return {
    trialDays: Number.isFinite(daysRaw) && daysRaw >= 0 ? daysRaw : 14,
    priceLabel: getSetting(db, 'price_label', '9,99 € / месяц')
  };
}

export function evaluateCoachSubscription(db, user) {
  if (!user || user.base_role !== 'coach') {
    return { allowed: true, status: 'free_member', expiresAt: null };
  }
  let sub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(user.id);
  if (!sub) {
    createInitialCoachSubscription(db, user.id);
    sub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(user.id);
  }
  const now = Date.now();
  const priceLabel = getSetting(db, 'price_label', '9,99 € / месяц');
  const paymentContact = getSetting(db, 'payment_contact', '');
  if (sub.status === 'lifetime') {
    return { allowed: true, status: 'lifetime', expiresAt: null, daysLeft: null, priceLabel, paymentContact };
  }
  if (sub.status === 'blocked') {
    return {
      allowed: false,
      status: 'blocked',
      expiresAt: sub.expires_at,
      daysLeft: 0,
      priceLabel,
      paymentContact
    };
  }
  if (sub.expires_at && sub.expires_at <= now) {
    return {
      allowed: false,
      status: 'expired',
      expiresAt: sub.expires_at,
      daysLeft: 0,
      priceLabel,
      paymentContact
    };
  }
  const daysLeft = sub.expires_at ? Math.max(1, Math.ceil((sub.expires_at - now) / 86400000)) : null;
  return { allowed: true, status: sub.status, expiresAt: sub.expires_at, daysLeft, priceLabel, paymentContact };
}

export function recordDownload(db, kind, userAgent = '') {
  db.prepare('INSERT INTO downloads(id, kind, user_agent, created_at) VALUES (?, ?, ?, ?)')
    .run(randomUUID(), kind, String(userAgent || '').slice(0, 250), Date.now());
}

export function getOwnerDashboardData(db) {
  const now = Date.now();
  const coaches = db.prepare(`
    SELECT u.id, u.email, u.name, u.created_at,
           s.status, s.expires_at, s.note, s.updated_at
    FROM users u
    LEFT JOIN coach_subscriptions s ON s.user_id = u.id
    WHERE u.base_role = 'coach'
    ORDER BY u.created_at DESC, u.name ASC
  `).all().map(c => {
    const groupIds = db.prepare('SELECT id, name FROM groups WHERE owner_id = ?').all(c.id);
    let membersCount = 0;
    for (const g of groupIds) {
      membersCount += db.prepare('SELECT count(*) AS n FROM memberships WHERE group_id = ?').get(g.id).n;
    }
    let effectiveStatus = c.status || 'trial';
    if (effectiveStatus !== 'lifetime' && effectiveStatus !== 'blocked' && c.expires_at && c.expires_at <= now) {
      effectiveStatus = 'expired';
    }
    return {
      id: c.id,
      email: c.email,
      name: c.name,
      createdAt: c.created_at || 0,
      status: effectiveStatus,
      expiresAt: c.expires_at || null,
      note: c.note || '',
      groupsCount: groupIds.length,
      groupNames: groupIds.map(g => g.name),
      membersCount
    };
  });

  const apkDownloads = db.prepare("SELECT count(*) AS n FROM downloads WHERE kind = 'apk'").get().n;
  const pwaInstalls = db.prepare("SELECT count(*) AS n FROM downloads WHERE kind = 'pwa'").get().n;
  const totalGroups = db.prepare('SELECT count(*) AS n FROM groups').get().n;
  const totalMemberships = db.prepare('SELECT count(*) AS n FROM memberships').get().n;
  const totalEvents = db.prepare('SELECT count(*) AS n FROM events').get().n;
  const totalAnnotations = db.prepare('SELECT count(*) AS n FROM annotations').get().n;

  return {
    stats: {
      apkDownloads,
      pwaInstalls,
      totalDownloads: apkDownloads + pwaInstalls,
      totalCoaches: coaches.length,
      paidCoaches: coaches.filter(c => c.status === 'active' || c.status === 'lifetime').length,
      trialCoaches: coaches.filter(c => c.status === 'trial').length,
      inactiveCoaches: coaches.filter(c => c.status === 'expired' || c.status === 'blocked').length,
      totalGroups,
      totalMemberships,
      totalEvents,
      totalAnnotations
    },
    settings: {
      defaultTrialDays: getSetting(db, 'default_trial_days', '14'),
      priceLabel: getSetting(db, 'price_label', '9,99 € / месяц'),
      paymentContact: getSetting(db, 'payment_contact', '')
    },
    coaches
  };
}
