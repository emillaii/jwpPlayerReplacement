require('dotenv').config();

const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const crypto = require('crypto');

const USERS_TABLE = 'playback_users';
const SESSIONS_TABLE = 'playback_user_sessions';
const EVENTS_TABLE = 'playback_video_events';
const LAST_WATCH_TABLE = 'playback_last_watch';
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',')
  .map((email) => email.trim().toLowerCase())
  .filter(Boolean);
const MOBILE_UA_REGEX =
  /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Windows Phone|Mobile/i;

const app = express();
const PORT = process.env.PORT || 3003;
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS) || 7 * 24 * 60 * 60 * 1000; // default 7 days

app.use(
  cors({
    origin: '*',
  }),
);
app.use(express.json());

const randomUUID = crypto.randomUUID
  ? () => crypto.randomUUID()
  : () => crypto.randomBytes(16).toString('hex');

const pool = new Pool({
  ...(process.env.DATABASE_URL ? { connectionString: process.env.DATABASE_URL } : {}),
  ...(process.env.PGSSLMODE === 'require' ? { ssl: { rejectUnauthorized: false } } : {}),
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ${USERS_TABLE} (
      id SERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      is_admin BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ${SESSIONS_TABLE} (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES ${USERS_TABLE}(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ${EVENTS_TABLE} (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES ${USERS_TABLE}(id) ON DELETE CASCADE,
      event_type TEXT NOT NULL,
      cur_time INTEGER,
      share_id TEXT,
      other_vid TEXT,
      page_load_id TEXT,
      path TEXT,
      client_timestamp TIMESTAMPTZ,
      manifest_url TEXT,
      payload JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(
    `CREATE INDEX IF NOT EXISTS idx_${EVENTS_TABLE}_user_id ON ${EVENTS_TABLE}(user_id)`,
  );
  await pool.query(
    `CREATE INDEX IF NOT EXISTS idx_${EVENTS_TABLE}_event_type_created_at ON ${EVENTS_TABLE}(event_type, created_at DESC)`,
  );

  await pool.query(
    `ALTER TABLE ${USERS_TABLE} ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE`,
  );
  await pool.query(
    `ALTER TABLE ${EVENTS_TABLE} ADD COLUMN IF NOT EXISTS manifest_url TEXT`,
  );
  await pool.query(
    `CREATE INDEX IF NOT EXISTS idx_${EVENTS_TABLE}_manifest_url_created_at ON ${EVENTS_TABLE}(manifest_url, created_at DESC)`,
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ${LAST_WATCH_TABLE} (
      user_id INTEGER NOT NULL REFERENCES ${USERS_TABLE}(id) ON DELETE CASCADE,
      manifest_url TEXT NOT NULL,
      page_load_id TEXT,
      position_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, manifest_url)
    )
  `);
  await pool.query(
    `CREATE INDEX IF NOT EXISTS idx_${LAST_WATCH_TABLE}_updated_at ON ${LAST_WATCH_TABLE}(updated_at DESC)`,
  );
}

initDb().catch((error) => {
  console.error('Failed to initialize database schema', error);
  process.exit(1);
});

function hashPassword(password, existingSalt) {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt, hash };
}

function verifyPassword(password, storedHash, storedSalt) {
  if (!storedHash || !storedSalt) {
    return false;
  }
  try {
    const { hash } = hashPassword(password, storedSalt);
    const a = Buffer.from(storedHash, 'hex');
    const b = Buffer.from(hash, 'hex');
    if (a.length !== b.length) {
      return false;
    }
    return crypto.timingSafeEqual(a, b);
  } catch (error) {
    console.error('Password verification failed', error);
    return false;
  }
}

async function createSession(userId) {
  const token = randomUUID();
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
  await pool.query(
    `INSERT INTO ${SESSIONS_TABLE} (token, user_id, expires_at) VALUES ($1, $2, $3)`,
    [token, userId, expiresAt],
  );
  return { token, expiresAt };
}

async function getSession(token) {
  const { rows } = await pool.query(
    `SELECT user_id FROM ${SESSIONS_TABLE} WHERE token = $1 AND expires_at > NOW()`,
    [token],
  );
  return rows[0] || null;
}

function asyncHandler(handler) {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

const authenticate = asyncHandler(async (req, res, next) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

  if (!token) {
    res.status(401).json({ error: 'Missing authorization token' });
    return;
  }

  const session = await getSession(token);
  if (!session) {
    res.status(401).json({ error: 'Invalid or expired session' });
    return;
  }

  const { rows } = await pool.query(
    `SELECT id, email, is_admin FROM ${USERS_TABLE} WHERE id = $1`,
    [session.user_id],
  );
  if (!rows[0]) {
    res.status(401).json({ error: 'User not found' });
    return;
  }

  req.user = {
    id: rows[0].id,
    email: rows[0].email,
    is_admin: rows[0].is_admin,
  };
  req.sessionToken = token;
  next();
});

app.get(
  '/api/health',
  asyncHandler(async (req, res) => {
    await pool.query('SELECT 1'); // basic connectivity check
    res.json({ status: 'ok' });
  }),
);

app.post(
  '/api/register',
  asyncHandler(async (req, res) => {
    const { email, password } = req.body || {};
    const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';

    if (!normalizedEmail || !password || password.length < 6) {
      res.status(400).json({ error: 'Email and password (>= 6 chars) are required' });
      return;
    }

    const { rows: existing } = await pool.query(`SELECT id FROM ${USERS_TABLE} WHERE email = $1`, [
      normalizedEmail,
    ]);
    if (existing.length > 0) {
      res.status(409).json({ error: 'User already exists' });
      return;
    }

    const { salt, hash } = hashPassword(password);
    const isAdmin = ADMIN_EMAILS.includes(normalizedEmail);
    const {
      rows: [user],
    } = await pool.query(
      `INSERT INTO ${USERS_TABLE} (email, password_hash, password_salt, is_admin) VALUES ($1, $2, $3, $4) RETURNING id, email, is_admin`,
      [normalizedEmail, hash, salt, isAdmin],
    );

    const session = await createSession(user.id);
    res.status(201).json({
      user,
      token: session.token,
    });
  }),
);

app.post(
  '/api/login',
  asyncHandler(async (req, res) => {
    const { email, password } = req.body || {};
    const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';

    if (!normalizedEmail || !password) {
      res.status(400).json({ error: 'Email and password are required' });
      return;
    }

    const {
      rows: [user],
    } = await pool.query(
      `SELECT id, email, password_hash, password_salt, is_admin FROM ${USERS_TABLE} WHERE email = $1`,
      [normalizedEmail],
    );

    if (!user || !verifyPassword(password, user.password_hash, user.password_salt)) {
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }

    const session = await createSession(user.id);
    res.json({
      user: { id: user.id, email: user.email, is_admin: user.is_admin },
      token: session.token,
    });
  }),
);

app.post(
  '/api/events',
  authenticate,
  asyncHandler(async (req, res) => {
    const {
      eventType,
      curTime,
      others,
      pageLoadId,
      shareId,
      otherVid,
      path,
      clientTimestamp,
      manifestUrl,
    } = req.body || {};

    if (!eventType || typeof eventType !== 'string') {
      res.status(400).json({ error: 'eventType is required' });
      return;
    }

    const normalizedCurTime =
      typeof curTime === 'number' && Number.isFinite(curTime) ? Math.round(curTime) : null;

    let parsedClientTimestamp = null;
    if (typeof clientTimestamp === 'number' && Number.isFinite(clientTimestamp)) {
      parsedClientTimestamp = new Date(clientTimestamp);
    } else if (typeof clientTimestamp === 'string' && clientTimestamp) {
      const parsed = new Date(clientTimestamp);
      if (!Number.isNaN(parsed.valueOf())) {
        parsedClientTimestamp = parsed;
      }
    }

    const {
      rows: [inserted],
    } = await pool.query(
      `
        INSERT INTO ${EVENTS_TABLE} (
          user_id,
          event_type,
          cur_time,
          share_id,
          other_vid,
          page_load_id,
          path,
          client_timestamp,
          manifest_url,
          payload
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING id
      `,
      [
        req.user.id,
        eventType,
        normalizedCurTime,
        shareId ?? null,
        otherVid ?? null,
        pageLoadId ?? null,
        path ?? null,
        parsedClientTimestamp,
        manifestUrl ?? null,
        req.body,
      ],
    );

    res.status(201).json({ id: inserted.id });
  }),
);

const buildResourceStatsQuery = () => `
  SELECT
    manifest_url,
    COUNT(*) AS total_events,
    COUNT(DISTINCT user_id) AS unique_users,
    COUNT(*) FILTER (WHERE event_type = 'firstplay') AS firstplay_events,
    COUNT(*) FILTER (WHERE event_type = 'playing') AS playing_events,
    COUNT(*) FILTER (WHERE event_type = 'pause') AS pause_events,
    COUNT(*) FILTER (WHERE event_type = 'ended') AS ended_events,
    COUNT(*) FILTER (WHERE event_type = 'timeinterval') AS timeinterval_events,
    MAX(created_at) AS last_event_at
  FROM ${EVENTS_TABLE}
  WHERE manifest_url IS NOT NULL
  GROUP BY manifest_url
  ORDER BY manifest_url ASC
`;

const classifyDevice = (userAgent) => {
  if (!userAgent || typeof userAgent !== 'string') {
    return 'unknown';
  }
  return MOBILE_UA_REGEX.test(userAgent) ? 'mobile' : 'desktop';
};

const parseRangeSeconds = (rangeStr) => {
  if (typeof rangeStr !== 'string') {
    return 0;
  }
  const parts = rangeStr.split('-');
  if (parts.length !== 2) {
    return 0;
  }
  const start = Number(parts[0]);
  const end = Number(parts[1]);
  if (!Number.isFinite(start) || !Number.isFinite(end)) {
    return 0;
  }
  const normalizedStart = Math.min(start, end);
  const normalizedEnd = Math.max(start, end);
  return Math.max(0, normalizedEnd - normalizedStart + 1);
};

function buildManifestDetail(rows, userEmailMap = new Map()) {
  const uniqueUserIds = new Set();
  const eventCounts = {
    firstplay: 0,
    playing: 0,
    pause: 0,
    ended: 0,
    timeinterval: 0,
  };

  const lastTimeintervalByPageLoad = new Map();

  rows.forEach((row) => {
    uniqueUserIds.add(row.user_id);
    const payload = row.payload || {};
    const eventType = row.event_type;

    if (Object.prototype.hasOwnProperty.call(eventCounts, eventType)) {
      eventCounts[eventType] += 1;
    }

    if (eventType === 'timeinterval') {
      const pageLoadId = payload?.pageLoadId || row.page_load_id;
      if (!pageLoadId) {
        return;
      }
      const payloadRepetitive =
        payload?.others?.repetitive ||
        payload?.repetitive ||
        null;
      const payloadRanges =
        payload?.others?.ranges ||
        payload?.ranges ||
        null;
      const payloadTotalDuration =
        payload?.others?.totalDuration ??
        payload?.totalDuration ??
        null;
      const payloadUserAgent =
        payload?.others?.useragent ||
        payload?.others?.userAgent ||
        payload?.useragent ||
        payload?.userAgent ||
        null;
      let payloadIsMobile = payload?.others?.isMobile ?? payload?.isMobile ?? null;
      if (typeof payloadIsMobile === 'string') {
        payloadIsMobile = payloadIsMobile.toLowerCase() === 'true';
      } else if (typeof payloadIsMobile === 'number') {
        payloadIsMobile = payloadIsMobile === 1;
      } else if (typeof payloadIsMobile !== 'boolean') {
        payloadIsMobile = null;
      }

      const existing = lastTimeintervalByPageLoad.get(pageLoadId) || {
        userId: row.user_id,
        repetitive: null,
        ranges: [],
        totalDuration: null,
        userAgent: null,
        isMobile: null,
        createdAt: null,
      };

      existing.userId = row.user_id;
      if (payloadRepetitive && typeof payloadRepetitive === 'object') {
        existing.repetitive = payloadRepetitive;
      }
      if (Array.isArray(payloadRanges)) {
        existing.ranges = payloadRanges;
      }
      const durationNumber = Number(payloadTotalDuration);
      if (Number.isFinite(durationNumber) && durationNumber > 0) {
        existing.totalDuration = durationNumber;
      }
      if (payloadUserAgent) {
        existing.userAgent = payloadUserAgent;
      }
      if (payloadIsMobile !== null) {
        existing.isMobile = payloadIsMobile;
      }

      if (row.created_at) {
        existing.createdAt = row.created_at;
      }

      lastTimeintervalByPageLoad.set(pageLoadId, existing);
    }
  });

  const segmentTotals = new Map();
  let maxBuckets = 0;
  const completenessBuckets = new Array(10).fill(0);
  const deviceCounts = { mobile: 0, desktop: 0, unknown: 0 };
  const userAgentCounts = new Map();
  const sessionsByUser = new Map();

  lastTimeintervalByPageLoad.forEach((entry, pageLoadId) => {
    const { userId, repetitive, ranges, totalDuration, userAgent, isMobile } = entry;

    if (!Number.isFinite(totalDuration) || totalDuration <= 0) {
      return;
    }

    if (repetitive) {
      const { total } = repetitive;
      const totalNumber = Number(total);
      if (Number.isFinite(totalNumber) && totalNumber > 0) {
        maxBuckets = Math.max(maxBuckets, totalNumber);
      }
      Object.entries(repetitive).forEach(([bucketKey, value]) => {
        if (bucketKey === 'total') {
          return;
        }
        const bucketNumber = Number(bucketKey);
        const seconds = Number(value);
        if (!Number.isFinite(bucketNumber) || !Number.isFinite(seconds)) {
          return;
        }
        segmentTotals.set(bucketNumber, (segmentTotals.get(bucketNumber) || 0) + seconds);
      });
    }

    const coveredSeconds = Array.isArray(ranges)
      ? ranges.reduce((acc, current) => acc + parseRangeSeconds(current), 0)
      : 0;
    const completenessPercent = Math.max(
      0,
      Math.min(100, (coveredSeconds / totalDuration) * 100),
    );
    const bucketIndex = Math.min(9, Math.floor(completenessPercent / 10));
    completenessBuckets[bucketIndex] += 1;

    let deviceType;
    if (isMobile === true) {
      deviceType = 'mobile';
    } else if (isMobile === false) {
      deviceType = 'desktop';
    } else {
      deviceType = classifyDevice(userAgent);
    }
    deviceCounts[deviceType] = (deviceCounts[deviceType] || 0) + 1;

    const uaKey = userAgent || 'Unknown';
    const existingUA = userAgentCounts.get(uaKey) || { count: 0, deviceType };
    existingUA.count += 1;
    existingUA.deviceType = deviceType;
    userAgentCounts.set(uaKey, existingUA);

    const sessionRecord = {
      pageLoadId,
      userId,
      email: userEmailMap.get(String(userId)) || userEmailMap.get(Number(userId)) || null,
      watchSeconds: coveredSeconds,
      totalDuration,
      completionPercent: Number(completenessPercent.toFixed(2)),
      deviceType,
      userAgent: uaKey,
      ranges: Array.isArray(ranges) ? ranges : [],
      repetitive: repetitive || null,
      createdAt: entry.createdAt ? new Date(entry.createdAt).toISOString() : null,
    };

    if (!sessionsByUser.has(userId)) {
      sessionsByUser.set(userId, []);
    }
    sessionsByUser.get(userId).push(sessionRecord);
  });

  const histogramBuckets = Array.from(segmentTotals.entries())
    .sort(([a], [b]) => a - b)
    .map(([bucket, seconds]) => ({
      bucket,
      seconds: Math.round(seconds * 100) / 100,
      positionPercent:
        maxBuckets > 0 ? Math.round((bucket / maxBuckets) * 10000) / 100 : null,
    }));

  const completenessHistogram = completenessBuckets.map((count, index) => ({
    range: `${index * 10}-${index === 9 ? 100 : (index + 1) * 10}%`,
    count,
  }));

  const userAgents = Array.from(userAgentCounts.entries())
    .map(([ua, info]) => ({
      userAgent: ua,
      sessions: info.count,
      deviceType: info.deviceType,
    }))
    .sort((a, b) => b.sessions - a.sessions);

  const userBreakdown = Array.from(sessionsByUser.entries())
    .map(([userId, sessions]) => {
      const totalWatchSeconds = sessions.reduce((acc, session) => acc + session.watchSeconds, 0);
      const averageCompletion = sessions.length
        ? sessions.reduce((acc, session) => acc + session.completionPercent, 0) /
          sessions.length
        : 0;
      const mobileSessions = sessions.filter((session) => session.deviceType === 'mobile').length;
      const desktopSessions = sessions.filter((session) => session.deviceType === 'desktop').length;
      const unknownSessions = sessions.filter((session) => session.deviceType === 'unknown').length;

      const email =
        userEmailMap.get(String(userId)) ??
        userEmailMap.get(Number(userId)) ??
        null;
      return {
        userId,
        email,
        sessionsCount: sessions.length,
        totalWatchSeconds: Math.round(totalWatchSeconds),
        averageCompletion: Number(averageCompletion.toFixed(2)),
        mobileSessions,
        desktopSessions,
        unknownSessions,
      };
    })
    .sort((a, b) => b.totalWatchSeconds - a.totalWatchSeconds);

  return {
    summary: {
      totalEvents: rows.length,
      uniqueUsers: uniqueUserIds.size,
      eventCounts,
      deviceBreakdown: deviceCounts,
      segmentHistogram: {
        totalBuckets: maxBuckets,
        buckets: histogramBuckets,
      },
      completenessHistogram: {
        totalSessions: lastTimeintervalByPageLoad.size,
        buckets: completenessHistogram,
      },
      userAgents,
      userBreakdown,
    },
    sessionsByUser,
  };
}

app.get(
  '/api/continuewatch',
  authenticate,
  asyncHandler(async (req, res) => {
    const manifestUrl = typeof req.query.manifestUrl === 'string' ? req.query.manifestUrl.trim() : '';
    if (!manifestUrl) {
      res.status(400).json({ error: 'manifestUrl is required' });
      return;
    }

    const {
      rows: [row],
    } = await pool.query(
      `SELECT page_load_id, position_seconds, updated_at FROM ${LAST_WATCH_TABLE} WHERE user_id = $1 AND manifest_url = $2`,
      [req.user.id, manifestUrl],
    );

    if (!row) {
      res.json({
        manifestUrl,
        pageLoadId: null,
        positionSeconds: null,
        updatedAt: null,
      });
      return;
    }

    res.json({
      manifestUrl,
      pageLoadId: row.page_load_id,
      positionSeconds: Number(row.position_seconds) || 0,
      updatedAt: row.updated_at,
    });
  }),
);

app.post(
  '/api/continuewatch',
  authenticate,
  asyncHandler(async (req, res) => {
    const { manifestUrl, pageLoadId, positionSeconds } = req.body || {};
    const trimmedManifestUrl = typeof manifestUrl === 'string' ? manifestUrl.trim() : '';
    if (!trimmedManifestUrl) {
      res.status(400).json({ error: 'manifestUrl is required' });
      return;
    }

    const position = Number(positionSeconds);
    const safePosition = Number.isFinite(position) && position >= 0 ? position : 0;
    const safePageLoadId = typeof pageLoadId === 'string' ? pageLoadId : null;

    const {
      rows: [row],
    } = await pool.query(
      `
        INSERT INTO ${LAST_WATCH_TABLE} (user_id, manifest_url, page_load_id, position_seconds)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (user_id, manifest_url)
        DO UPDATE
          SET page_load_id = EXCLUDED.page_load_id,
              position_seconds = EXCLUDED.position_seconds,
              updated_at = NOW()
        RETURNING page_load_id, position_seconds, updated_at
      `,
      [req.user.id, trimmedManifestUrl, safePageLoadId, safePosition],
    );

    res.json({
      manifestUrl: trimmedManifestUrl,
      pageLoadId: row.page_load_id,
      positionSeconds: Number(row.position_seconds) || 0,
      updatedAt: row.updated_at,
    });
  }),
);

app.get(
  '/api/admin/resources',
  authenticate,
  asyncHandler(async (req, res) => {
    if (!req.user.is_admin) {
      res.status(403).json({ error: 'Admin access required' });
      return;
    }

    const { rows } = await pool.query(buildResourceStatsQuery());

    res.json({
      resources: rows.map((row) => ({
        manifestUrl: row.manifest_url,
        totalEvents: Number(row.total_events) || 0,
        uniqueUsers: Number(row.unique_users) || 0,
        firstPlayEvents: Number(row.firstplay_events) || 0,
        playingEvents: Number(row.playing_events) || 0,
        pauseEvents: Number(row.pause_events) || 0,
        endedEvents: Number(row.ended_events) || 0,
        timeIntervalEvents: Number(row.timeinterval_events) || 0,
        lastEventAt: row.last_event_at,
      })),
    });
  }),
);

app.get(
  '/api/resources',
  asyncHandler(async (req, res) => {
    const { rows } = await pool.query(buildResourceStatsQuery());

    res.json({
      resources: rows.map((row) => ({
        manifestUrl: row.manifest_url,
        totalEvents: Number(row.total_events) || 0,
        uniqueUsers: Number(row.unique_users) || 0,
        firstPlayEvents: Number(row.firstplay_events) || 0,
        playingEvents: Number(row.playing_events) || 0,
        pauseEvents: Number(row.pause_events) || 0,
        endedEvents: Number(row.ended_events) || 0,
        timeIntervalEvents: Number(row.timeinterval_events) || 0,
        lastEventAt: row.last_event_at,
      })),
    });
  }),
);

app.get(
  '/api/resources/detail',
  asyncHandler(async (req, res) => {
    const manifestUrl = req.query.manifestUrl;
    if (!manifestUrl) {
      res.status(400).json({ error: 'manifestUrl query parameter is required' });
      return;
    }

    const { rows } = await pool.query(
      `SELECT user_id, event_type, payload, page_load_id, created_at FROM ${EVENTS_TABLE} WHERE manifest_url = $1 ORDER BY created_at ASC`,
      [manifestUrl],
    );
    const uniqueUserIds = Array.from(new Set(rows.map((row) => row.user_id))).filter((id) =>
      Number.isInteger(id),
    );

    let userEmailMap = new Map();
    if (uniqueUserIds.length) {
      const { rows: userRows } = await pool.query(
        `SELECT id, email FROM ${USERS_TABLE} WHERE id = ANY($1::int[])`,
        [uniqueUserIds],
      );
      userEmailMap = new Map(userRows.map((user) => [String(user.id), user.email]));
    }

    const { summary, sessionsByUser } = buildManifestDetail(rows, userEmailMap);

    res.json({
      manifestUrl,
      ...summary,
      userBreakdown: summary.userBreakdown,
      userSessions: Array.from(sessionsByUser.entries()).map(([userId, sessions]) => ({
        userId,
        email: userEmailMap.get(String(userId)) || null,
        sessions,
      })),
    });
  }),
);

app.get('/resourcespace/lib/mmer/avbjs.php', (req, res) => {
  res.json(['1', '2']);
});

app.get('/resourcespace/pages/download_mp4.php', (req, res) => {
  res
    .type('application/javascript')
    .send(
      'detectVideoPlayback("http:\\/\\/mmer2.hkmu.edu.hk\\/resourcespace\\/filestore\\/08d464b27ad64ae36aa5396b3ffc9865\\/68ec58ed\\/9\\/9\\/6\\/0\\/3_e63fb5cc372d9cd\\/30699_alt_33071_8b0ecdebbf59574.mp4")',
    );
});

// generic error handler last
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('Unhandled server error', err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`API server listening on port ${PORT}`);
});
