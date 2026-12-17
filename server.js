require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');
const Redis = require('ioredis');
const { v4: uuidv4 } = require('uuid');
const UAParser = require('ua-parser-js');

const path = require('path');
const dns = require('dns').promises;

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const redis = new Redis({
    host: process.env.REDIS_HOST || '127.0.0.1',
    port: process.env.REDIS_PORT || 6379,
});

redis.on('connect', () => console.log('✅ Redis connected successfully'));
redis.on('error', (err) => console.error('❌ Redis Connection Error:', err));

app.set('trust proxy', true);
app.use(express.json());

const { createSslRouter } = require('./sslRoutes');
app.use('/api/admin', createSslRouter({ pool, requireDashboardAuth }));

// --- Helper functions ---

function getClientIp(req) {
    const xff = req.headers['x-forwarded-for'];
    if (xff) {
        return xff.split(',')[0].trim();
    }
    return req.headers['x-real-ip'] || req.socket.remoteAddress || '';
}

function isBotUserAgent(ua = '') {
    return /facebookexternalhit|facebot|zalopreview|zalo-bot|telegrambot|whatsapp|twitterbot|linkedinbot|slackbot|discordbot|googlebot|bingbot|crawler|spider|preview/i.test(
        ua
    );
}

function detectInAppBrowser(ua = '') {
    if (/zalo/i.test(ua)) return { isInApp: true, browserName: 'Zalo' };
    if (/fban|fbav|fb_iab/i.test(ua)) return { isInApp: true, browserName: 'Facebook' };
    if (/instagram/i.test(ua)) return { isInApp: true, browserName: 'Instagram' };
    if (/tiktok|musical_ly/i.test(ua)) return { isInApp: true, browserName: 'TikTok' };
    return { isInApp: false, browserName: null };
}

function parseDeviceInfo(uaString = '') {
    const parser = new UAParser(uaString);
    const os = parser.getOS();
    const device = parser.getDevice();
    const browser = parser.getBrowser();
    const iab = detectInAppBrowser(uaString);

    let platform = 'desktop';
    const osNameLower = (os.name || '').toLowerCase();
    if (osNameLower.includes('ios') || /iphone|ipad|ipod/i.test(uaString)) {
        platform = 'ios';
    } else if (osNameLower.includes('android') || /android/i.test(uaString)) {
        platform = 'android';
    }

    let deviceType = 'desktop';
    if (device.type === 'mobile' || platform === 'ios' || platform === 'android') {
        deviceType = device.type === 'tablet' ? 'tablet' : 'smartphone';
    }

    const osVersion = os.version || '';
    const deviceModel = device.model || (platform === 'ios' ? 'iPhone' : 'Unknown');
    const browserName = iab.isInApp ? iab.browserName : browser.name || 'Unknown';

    return {
        platform,
        osName: os.name || 'Unknown',
        osVersion,
        deviceModel,
        deviceType,
        browserName,
        isInAppBrowser: iab.isInApp,
    };
}

function buildFingerprintHash(ip, platform, osVersion, deviceModel) {
    const raw = `${ip}|${platform}|${osVersion}|${deviceModel}`;
    return crypto.createHash('sha256').update(raw).digest('hex');
}

function extractTouchIdFromReferrer(referrer = '') {
    if (!referrer) return null;
    const match = referrer.match(/touch_id=([0-9a-fA-F-]{36})/);
    return match ? match[1] : null;
}

/**
 * Dựng custom URI scheme hoàn chỉnh, ví dụ:
 * uriScheme = 'aka', deepLinkUrl = 'aka://banking/card-apply' hoặc 'banking/card-apply'
 * -> aka://banking/card-apply?touch_id=<uuid>&...
 */
function buildCustomSchemeUrl({ uriScheme, deepLinkUrl, slug, touchId, query = {} }) {
    if (!uriScheme) return '';

    const cleanScheme = uriScheme.replace(/:\/\/.*$/, '').replace(/[^a-zA-Z0-9+.-]/g, '');
    if (!cleanScheme) return '';

    let targetUrl;
    const rawDl = (deepLinkUrl || '').trim();

    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(rawDl)) {
        // Đã có sẵn dạng aka://banking/card-apply
        targetUrl = new URL(rawDl);
    } else if (rawDl) {
        // Dạng đường dẫn như banking/card-apply hoặc /banking/card-apply
        targetUrl = new URL(`${cleanScheme}://${rawDl.replace(/^\/+/, '')}`);
    } else {
        targetUrl = new URL(`${cleanScheme}://${slug}`);
    }

    if (touchId) {
        targetUrl.searchParams.set('touch_id', touchId);
    }

    const reservedKeys = new Set(['aka_force_deeplink']);
    for (const [key, val] of Object.entries(query)) {
        if (!reservedKeys.has(key) && val !== undefined && val !== null && !targetUrl.searchParams.has(key)) {
            targetUrl.searchParams.set(key, String(val));
        }
    }

    return targetUrl.toString();
}

function renderInterstitialHtml({
    title,
    description,
    imageUrl,
    schemeUrl,
    forceDeeplink,
    storeUrl,
    webUrl,
}) {
    const targetFallback = storeUrl || webUrl || 'https://akadigital.net';

    return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title || 'Đang chuyển hướng...'}</title>
  <meta property="og:title" content="${title || 'AKA Digital Link'}" />
  <meta property="og:description" content="${description || 'Mở hoặc tải ứng dụng ngay'}" />
  ${imageUrl ? `<meta property="og:image" content="${imageUrl}" />` : ''}
  <style>
    body { font-family: Arial, sans-serif; background: #f5f7fa; color: #111827; text-align: center; padding: 40px 20px; }
    .card { max-width: 420px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 28px 20px; box-shadow: 0 4px 16px rgba(0,0,0,0.08); }
    .btn { display: block; width: 100%; box-sizing: border-box; margin-top: 12px; padding: 14px; border-radius: 8px; text-decoration: none; font-weight: bold; }
    .btn-primary { background: #2563eb; color: #fff; }
    .btn-secondary { background: #e5e7eb; color: #111827; }
    .hint { font-size: 13px; color: #6b7280; margin-top: 16px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="card">
    <h2>${title || 'Đang mở ứng dụng'}</h2>
    <p>${description || 'Nếu ứng dụng chưa tự mở, bấm nút bên dưới để tiếp tục.'}</p>
    ${schemeUrl ? `<a id="openAppBtn" class="btn btn-primary" href="${schemeUrl}">Mở trong ứng dụng</a>` : ''}
    <a id="storeBtn" class="btn ${schemeUrl ? 'btn-secondary' : 'btn-primary'}" href="${targetFallback}">Tải / Tiếp tục trên Store</a>
    <p class="hint">Nếu đang mở từ Zalo hoặc Facebook, hãy chọn dấu <strong>...</strong> ở góc và bấm <strong>Mở bằng trình duyệt</strong> để có trải nghiệm tốt nhất.</p>
  </div>
  <script>
    (function() {
      var uri = ${JSON.stringify(schemeUrl || '')};
      var forceDeeplink = ${JSON.stringify(Boolean(forceDeeplink))};
      var fallback = ${JSON.stringify(targetFallback)};
      var appOpened = false;

      document.addEventListener('visibilitychange', function() {
        if (document.hidden) {
          appOpened = true;
        }
      });

      if (forceDeeplink && uri) {
        window.location.href = uri;
        setTimeout(function() {
          if (!appOpened && !document.hidden) {
            window.location.href = fallback;
          }
        }, 1600);
      } else {
        setTimeout(function() {
          if (!appOpened && !document.hidden) {
            window.location.href = fallback;
          }
        }, 600);
      }
    })();
  </script>
</body>
</html>`;
}

const UUID_REGEX =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ZERO_UUID = '00000000-0000-0000-0000-000000000000';

function normalizeId(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const trimmed = raw.trim();
    if (!trimmed || trimmed === ZERO_UUID) return null;
    return UUID_REGEX.test(trimmed) ? trimmed.toUpperCase() : null;
}

app.get('/', (req, res) => res.redirect('/dashboard'));

// --- Health & Well-Known Endpoints ---

app.get('/health', async (req, res) => {
    try {
        await pool.query('SELECT 1');
        await redis.ping();
        res.json({ status: 'ok', service: 'go.akadigital.net', db: 'connected', redis: 'connected' });
    } catch (err) {
        res.status(500).json({ status: 'error', message: err.message });
    }
});

app.get('/.well-known/apple-app-site-association', async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT app_id, ios_team_id FROM links WHERE is_active = TRUE AND ios_team_id IS NOT NULL LIMIT 1'
        );
        const teamId = rows[0]?.ios_team_id || process.env.IOS_TEAM_ID || 'TEAMID1234';
        const bundleId = rows[0]?.app_id || process.env.IOS_BUNDLE_ID || 'com.akadigital.banking';

        res.setHeader('Content-Type', 'application/json');
        res.json({
            applinks: {
                apps: [],
                details: [
                    {
                        appID: `${teamId}.${bundleId}`,
                        paths: ['/*'],
                    },
                ],
            },
        });
    } catch (err) {
        res.status(500).json({ error: 'Failed to load AASA' });
    }
});

app.get('/.well-known/assetlinks.json', async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT app_id, android_sha256 FROM links WHERE is_active = TRUE AND android_sha256 IS NOT NULL LIMIT 1'
        );
        const packageName = rows[0]?.app_id || process.env.ANDROID_PACKAGE_NAME || 'com.akadigital.banking';
        const sha256 =
            rows[0]?.android_sha256 ||
            process.env.ANDROID_SHA256 ||
            '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00';

        res.setHeader('Content-Type', 'application/json');
        res.json([
            {
                relation: ['delegate_permission/common.handle_all_urls'],
                target: {
                    namespace: 'android_app',
                    package_name: packageName,
                    sha256_cert_fingerprints: [sha256],
                },
            },
        ]);
    } catch (err) {
        res.status(500).json({ error: 'Failed to load assetlinks.json' });
    }
});

// --- SDK API: Install / First Open Attribution ---

app.post('/api/v1/install', async (req, res) => {
    const {
        device_uid,
        customer_user_id = null,
        platform,
        os_version = '',
        device_model = '',
        device_category = null,
        app_version = null,
        sdk_version = null,
        bundle_id = null,
        advertising_id = null,
        android_id = null,
        oaid = null,
        idfa = null,
        idfv = null,
        att_status = null,
        is_lat = null,
        gp_referrer = null,
        gp_click_time = null,
        gp_install_begin_time = null,
        install_app_store = null,
        wifi = null,
        carrier = null,
        operator = null,
        language = null,
        gdpr_applies = false,
        ad_user_data_enabled = null,
        ad_personalization_enabled = null,
    } = req.body || {};

    if (!device_uid || !platform) {
        return res.status(400).json({ error: 'device_uid and platform are required' });
    }

    const cleanAdvertisingId = normalizeId(advertising_id);
    const cleanIdfa = normalizeId(idfa);
    const cleanIdfv = normalizeId(idfv);

    const ip = getClientIp(req);
    const installId = uuidv4();

    try {
        const existing = await pool.query(
            'SELECT * FROM install_attributions WHERE device_uid = $1 ORDER BY install_time ASC LIMIT 1',
            [device_uid]
        );
        if (existing.rows.length > 0) {
            const prev = existing.rows[0];
            let deeplinkUrl = null;
            if (prev.attributed_touch_id) {
                const touchRes = await pool.query('SELECT deeplink_url FROM touch_logs WHERE touch_id = $1', [
                    prev.attributed_touch_id,
                ]);
                deeplinkUrl = touchRes.rows[0]?.deeplink_url || null;
            }
            return res.json({
                attributed: Boolean(prev.attributed_touch_id),
                match_type: prev.match_type,
                install_id: prev.install_id,
                deeplink_url: deeplinkUrl,
                already_installed: true,
            });
        }

        let matchedTouch = null;
        let matchType = 'organic';

        // 1. Đối soát trực tiếp qua gp_referrer (Android)
        const referrerTouchId = extractTouchIdFromReferrer(gp_referrer);
        if (referrerTouchId) {
            const cached = await redis.get(`touch:${referrerTouchId}`);
            if (cached) {
                matchedTouch = JSON.parse(cached);
                matchType = 'gp_referrer';
            } else {
                const dbTouch = await pool.query('SELECT * FROM touch_logs WHERE touch_id = $1', [referrerTouchId]);
                if (dbTouch.rows.length > 0) {
                    matchedTouch = dbTouch.rows[0];
                    matchType = 'gp_referrer';
                }
            }
        }

        // 2. Đối soát qua ID (GAID / IDFA) nếu có
        if (!matchedTouch && (cleanAdvertisingId || cleanIdfa || cleanIdfv)) {
            const idTouchRes = await pool.query(
                `SELECT * FROM touch_logs
                WHERE is_blocked = FALSE
                AND touch_time >= NOW() - INTERVAL '7 days'
                AND (
                    ($1::text IS NOT NULL AND UPPER(TRIM(advertising_id)) = $1)
                    OR ($2::text IS NOT NULL AND UPPER(TRIM(idfa)) = $2)
                    OR ($3::text IS NOT NULL AND UPPER(TRIM(idfv)) = $3)
                )
                ORDER BY touch_time DESC LIMIT 1`,
                [cleanAdvertisingId, cleanIdfa, cleanIdfv]
            );
            if (idTouchRes.rows.length > 0) {
                matchedTouch = idTouchRes.rows[0];
                matchType = 'id_matching';
            }
        }

        // 3. Đối soát xác suất qua Fingerprint (chủ yếu cho iOS)
        if (!matchedTouch) {
            const fpHash = buildFingerprintHash(ip, platform.toLowerCase(), os_version, device_model);
            const cachedTouchId = await redis.get(`fp:${fpHash}`);
            if (cachedTouchId) {
                const touchRaw = await redis.get(`touch:${cachedTouchId}`);
                if (touchRaw) {
                    matchedTouch = JSON.parse(touchRaw);
                    matchType = 'probabilistic';
                } else {
                    const dbTouch = await pool.query('SELECT * FROM touch_logs WHERE touch_id = $1', [cachedTouchId]);
                    if (dbTouch.rows.length > 0) {
                        matchedTouch = dbTouch.rows[0];
                        matchType = 'probabilistic';
                    }
                }
            }
        }

        const attributedTouchId = matchedTouch ? matchedTouch.touch_id || matchedTouch.touchId : null;
        const attributedTouchType = matchedTouch ? matchedTouch.touch_type || matchedTouch.touchType || 'click' : null;
        const attributedTouchTime = matchedTouch ? matchedTouch.touch_time || matchedTouch.touchTime : null;
        const deeplinkUrl = matchedTouch ? matchedTouch.deeplink_url || matchedTouch.deeplinkUrl : null;

        await pool.query(
            `INSERT INTO install_attributions (
        install_id, device_uid, customer_user_id,
        attributed_touch_id, attributed_touch_type, attributed_touch_time,
        match_type, conversion_type, is_retargeting, is_primary_attribution,
        gp_referrer, gp_click_time, gp_install_begin_time, install_app_store,
        advertising_id, android_id, oaid, idfa, idfv, att_status, is_lat,
        platform, os_version, device_model, device_category,
        app_version, sdk_version, bundle_id, ip, wifi, carrier, operator, language,
        gdpr_applies, ad_user_data_enabled, ad_personalization_enabled
      ) VALUES (
        $1, $2, $3,
        $4, $5, $6,
        $7, 'install', FALSE, TRUE,
        $8, $9, $10, $11,
        $12, $13, $14, $15, $16, $17, $18,
        $19, $20, $21, $22,
        $23, $24, $25, $26, $27, $28, $29, $30,
        $31, $32, $33
      )`,
            [
                installId,
                device_uid,
                customer_user_id,
                attributedTouchId,
                attributedTouchType,
                attributedTouchTime,
                matchType,
                gp_referrer,
                gp_click_time,
                gp_install_begin_time,
                install_app_store || (platform.toLowerCase() === 'android' ? 'google_play' : 'app_store'),
                advertising_id,
                android_id,
                oaid,
                idfa,
                idfv,
                att_status,
                is_lat,
                platform.toLowerCase(),
                os_version,
                device_model,
                device_category,
                app_version,
                sdk_version,
                bundle_id,
                ip,
                wifi,
                carrier,
                operator,
                language,
                gdpr_applies,
                ad_user_data_enabled,
                ad_personalization_enabled,
            ]
        );

        res.json({
            attributed: Boolean(attributedTouchId),
            match_type: matchType,
            install_id: installId,
            touch_id: attributedTouchId,
            deeplink_url: deeplinkUrl,
            campaign: matchedTouch
                ? {
                    media_source: matchedTouch.media_source || matchedTouch.mediaSource,
                    campaign: matchedTouch.campaign,
                    adset: matchedTouch.adset,
                    ad: matchedTouch.ad,
                    sub_param_1: matchedTouch.sub_param_1 || matchedTouch.subParam1,
                    sub_param_2: matchedTouch.sub_param_2 || matchedTouch.subParam2,
                    sub_param_3: matchedTouch.sub_param_3 || matchedTouch.subParam3,
                    sub_param_4: matchedTouch.sub_param_4 || matchedTouch.subParam4,
                    sub_param_5: matchedTouch.sub_param_5 || matchedTouch.subParam5,
                }
                : null,
        });
    } catch (err) {
        console.error('Install attribution error:', err);
        res.status(500).json({ error: 'Internal Server Error' });
    }
});

// --- SDK API: In-App Events ---

app.post('/api/v1/event', async (req, res) => {
    const {
        device_uid,
        customer_user_id = null,
        event_name,
        event_source = 'SDK',
        event_value = {},
        event_revenue = null,
        event_revenue_currency = null,
        event_revenue_vnd = null,
        is_receipt_validated = null,
        app_version = null,
        wifi = null,
    } = req.body || {};

    if (!device_uid || !event_name) {
        return res.status(400).json({ error: 'device_uid and event_name are required' });
    }

    const ip = getClientIp(req);
    const eventId = uuidv4();

    try {
        const installRes = await pool.query(
            'SELECT install_id FROM install_attributions WHERE device_uid = $1 ORDER BY install_time DESC LIMIT 1',
            [device_uid]
        );
        const installId = installRes.rows[0]?.install_id || null;

        await pool.query(
            `INSERT INTO in_app_events (
        event_id, install_id, device_uid, customer_user_id,
        event_name, event_source, event_value,
        event_revenue, event_revenue_currency, event_revenue_vnd, is_receipt_validated,
        app_version, ip, wifi
      ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14)`,
            [
                eventId,
                installId,
                device_uid,
                customer_user_id,
                event_name,
                event_source,
                JSON.stringify(event_value || {}),
                event_revenue,
                event_revenue_currency,
                event_revenue_vnd,
                is_receipt_validated,
                app_version,
                ip,
                wifi,
            ]
        );

        res.json({ status: 'ok', event_id: eventId, install_id: installId });
    } catch (err) {
        console.error('In-app event error:', err);
        res.status(500).json({ error: 'Internal Server Error' });
    }
});

app.get('/api/internal/check-domain', async (req, res) => {
    const domain = (req.query.domain || '').toLowerCase().trim();
    if (!domain) return res.status(400).send('Missing domain');
    const { rows } = await pool.query(
        'SELECT 1 FROM custom_domains WHERE domain = $1 AND dns_verified = TRUE LIMIT 1',
        [domain]
    );
    return rows.length > 0 ? res.status(200).send('OK') : res.status(403).send('Forbidden');
});

// --- 1. Middleware bảo vệ Dashboard (Basic Auth) ---
function requireDashboardAuth(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const [scheme, encoded] = authHeader.split(' ');
    const expectedUser = process.env.ADMIN_USER || 'admin';
    const expectedPass = process.env.ADMIN_PASS || 'aka123456';

    if (scheme === 'Basic' && encoded) {
        const decoded = Buffer.from(encoded, 'base64').toString('utf8');
        const [user, pass] = decoded.split(':');
        if (user === expectedUser && pass === expectedPass) {
            return next();
        }
    }
    res.setHeader('WWW-Authenticate', 'Basic realm="AKA OneLink Dashboard"');
    return res.status(401).send('Authentication required');
}

// --- 2. Mở public UI tại /dashboard (hoặc /) ---
app.use('/dashboard', requireDashboardAuth, express.static(path.join(__dirname, 'public'), {
    index: 'aka_engagement_console.html'
}));

// --- 3. API cho UI gọi dữ liệu thật từ PostgreSQL ---

// Lấy danh sách OneLinks
app.get('/api/admin/links', requireDashboardAuth, async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT l.*,
                   COALESCE(t.clicks, 0)   AS clicks,
                   COALESCE(i.installs, 0) AS installs
            FROM links l
            LEFT JOIN (
                SELECT slug, COUNT(*)::int AS clicks
                FROM touch_logs
                GROUP BY slug
            ) t ON t.slug = l.slug
            LEFT JOIN (
                SELECT tl.slug, COUNT(*)::int AS installs
                FROM install_attributions ia
                JOIN touch_logs tl ON tl.touch_id = ia.attributed_touch_id
                GROUP BY tl.slug
            ) i ON i.slug = l.slug
            ORDER BY l.id ASC
        `);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Tạo / cập nhật OneLink
app.post('/api/admin/links', requireDashboardAuth, async (req, res) => {
    const {
        slug,
        app_id,
        app_name,
        ios_store_url,
        android_store_url,
        web_fallback_url,
        uri_scheme,
        ios_team_id,
        android_sha256,
        default_media_source,
        default_campaign,
        default_channel,
        default_deeplink_url,
        sub_param_1,
    } = req.body || {};

    if (!slug) {
        return res.status(400).json({ error: 'slug is required' });
    }

    try {
        const cleanDomain = String(req.body.domain || 'go.akadigital.net')
            .toLowerCase()
            .trim()
            .replace(/^https?:\/\//, '')
            .replace(/\/.*$/, '') || 'go.akadigital.net';

        const { rows } = await pool.query(
            `INSERT INTO links (
                slug,
                domain,
                app_id,
                app_name,
                ios_store_url,
                android_store_url,
                web_fallback_url,
                uri_scheme,
                ios_team_id,
                android_sha256,
                default_media_source,
                default_campaign,
                default_channel,
                default_deeplink_url,
                sub_param_1,
                is_active
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, TRUE
            )
            ON CONFLICT (slug) DO UPDATE SET
                domain = COALESCE(EXCLUDED.domain, links.domain),
                app_id = COALESCE(EXCLUDED.app_id, links.app_id),
                app_name = COALESCE(EXCLUDED.app_name, links.app_name),
                ios_store_url = COALESCE(EXCLUDED.ios_store_url, links.ios_store_url),
                android_store_url = COALESCE(EXCLUDED.android_store_url, links.android_store_url),
                web_fallback_url = COALESCE(EXCLUDED.web_fallback_url, links.web_fallback_url),
                uri_scheme = COALESCE(EXCLUDED.uri_scheme, links.uri_scheme),
                ios_team_id = COALESCE(EXCLUDED.ios_team_id, links.ios_team_id),
                android_sha256 = COALESCE(EXCLUDED.android_sha256, links.android_sha256),
                default_media_source = COALESCE(EXCLUDED.default_media_source, links.default_media_source),
                default_campaign = COALESCE(EXCLUDED.default_campaign, links.default_campaign),
                default_channel = COALESCE(EXCLUDED.default_channel, links.default_channel),
                default_deeplink_url = COALESCE(EXCLUDED.default_deeplink_url, links.default_deeplink_url),
                sub_param_1 = COALESCE(EXCLUDED.sub_param_1, links.sub_param_1),
                is_active = TRUE
            RETURNING *`,
            [
                slug,                                                              // $1
                cleanDomain,                                                       // $2
                app_id || process.env.IOS_BUNDLE_ID || 'com.ios.aka-banking',      // $3
                app_name || slug,                                                  // $4
                ios_store_url || 'https://apps.apple.com',                         // $5
                android_store_url || 'https://play.google.com/store/apps',         // $6
                web_fallback_url || 'https://akadigital.net',                      // $7
                uri_scheme || 'aka',                                               // $8
                ios_team_id || process.env.IOS_TEAM_ID || null,                    // $9
                android_sha256 || null,                                            // $10
                default_media_source || 'organic',                                 // $11
                default_campaign || null,                                          // $12
                default_channel || null,                                           // $13
                default_deeplink_url || null,                                      // $14
                sub_param_1 || null,                                               // $15
            ]
        );
        return res.json(rows[0]);
    } catch (err) {
        console.error('POST /api/admin/links error:', err);
        return res.status(500).json({ error: err.message });
    }
});

// Lấy danh sách Branded Domains
app.get('/api/admin/domains', requireDashboardAuth, async (req, res) => {
    try {
        const { rows } = await pool.query('SELECT * FROM custom_domains ORDER BY created_at DESC');
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Thêm Branded Domain mới
app.post('/api/admin/domains', requireDashboardAuth, async (req, res) => {
    const domain = (req.body.domain || '').toLowerCase().trim();
    const targetCname = (req.body.target_cname || 'go.akadigital.net').toLowerCase().trim();
    if (!domain) return res.status(400).json({ error: 'Domain is required' });

    try {
        const { rows } = await pool.query(
            `INSERT INTO custom_domains (domain, target_cname, dns_verified, ssl_status)
             VALUES ($1, $2, FALSE, 'pending')
             ON CONFLICT (domain) DO UPDATE SET target_cname = EXCLUDED.target_cname
             RETURNING *`,
            [domain, targetCname]
        );
        res.json(rows[0]);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Verify CNAME & Trigger Caddy On-Demand TLS
app.post('/api/admin/domains/:domain/verify', requireDashboardAuth, async (req, res) => {
    const domain = req.params.domain.toLowerCase().trim();
    try {
        const cnames = await dns.resolveCname(domain);
        const isMatched = cnames.some((c) => c.replace(/\.$/, '').toLowerCase() === 'go.akadigital.net');

        if (!isMatched) {
            return res.status(400).json({ verified: false, found: cnames, message: 'CNAME chưa trỏ về go.akadigital.net' });
        }

        await pool.query(
            `UPDATE custom_domains SET dns_verified = TRUE, ssl_status = 'active', verified_at = NOW() WHERE domain = $1`,
            [domain]
        );

        // Gọi mồi 1 request HTTPS để Caddy cấp cert ngay lập tức
        fetch(`https://${domain}/health`).catch(() => {});

        return res.json({ verified: true, domain, cnames });
    } catch (err) {
        return res.status(400).json({ verified: false, error: err.code || err.message });
    }
});

// --- Main Redirect & Touch Tracking Route ---

app.get('/:slug', async (req, res) => {
    const q = req.query;

    const advertisingId = normalizeId(q.advertising_id || q.gaid || null);
    const idfa = normalizeId(q.idfa || null);
    const idfv = normalizeId(q.idfv || q.aka_idfv || null);
    const oaid = q.oaid || null;
    
    const { slug } = req.params;
    if (slug === 'favicon.ico' || slug === 'robots.txt') {
        return res.status(204).end();
    }

    const ua = req.headers['user-agent'] || '';
    const ip = getClientIp(req);
    const httpReferrer = req.headers['referer'] || req.headers['referrer'] || null;
    const originalUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;

    try {
        const { rows } = await pool.query('SELECT * FROM links WHERE slug = $1 AND is_active = TRUE LIMIT 1', [slug]);
        if (rows.length === 0) {
            return res.status(404).send('Link not found');
        }

        const link = rows[0];

        // 1. Lọc Bot & Crawler preview (Zalo, Facebook, Telegram...)
        if (isBotUserAgent(ua)) {
            const ogHtml = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <title>${link.og_title || link.app_name || 'AKA Digital'}</title>
  <meta property="og:title" content="${link.og_title || link.app_name || 'AKA Digital'}" />
  <meta property="og:description" content="${link.og_description || 'Mở hoặc tải ứng dụng ngay'}" />
  ${link.og_image_url ? `<meta property="og:image" content="${link.og_image_url}" />` : ''}
</head>
<body><p>${link.og_title || link.app_name || 'AKA Digital'}</p></body>
</html>`;
            return res.status(200).send(ogHtml);
        }

        // 2. Bóc tách thông tin thiết bị & tham số chiến dịch
        const deviceInfo = parseDeviceInfo(ua);
        const akaForceDeeplink = q.aka_force_deeplink === 'true';

        const mediaSource = q.aka_media_source || q.pid || q.utm_source || link.default_media_source || 'direct';
        const channel = q.aka_channel || q.af_channel || q.utm_medium || link.default_channel || null;
        const campaign = q.aka_campaign || q.c || q.utm_campaign || link.default_campaign || null;
        const campaignId = q.aka_campaign_id || q.af_c_id || q.campaign_id || link.default_campaign_id || null;
        const adset = q.aka_adset || q.af_adset || link.default_adset || null;
        const adsetId = q.aka_adset_id || q.af_adset_id || null;
        const ad = q.aka_ad || q.af_ad || link.default_ad || null;
        const adId = q.aka_ad_id || q.af_ad_id || null;
        const adType = q.aka_ad_type || q.af_ad_type || null;
        const siteId = q.aka_siteid || q.af_siteid || null;
        const subSiteId = q.aka_sub_siteid || q.af_sub_siteid || null;
        const keywords = q.aka_keywords || q.af_keywords || q.utm_term || null;
        const keywordId = q.aka_keyword_id || q.af_keyword_id || null;

        const subParam1 = q.aka_sub1 || q.af_sub1 || link.sub_param_1 || null;
        const subParam2 = q.aka_sub2 || q.af_sub2 || link.sub_param_2 || null;
        const subParam3 = q.aka_sub3 || q.af_sub3 || link.sub_param_3 || null;
        const subParam4 = q.aka_sub4 || q.af_sub4 || link.sub_param_4 || null;
        const subParam5 = q.aka_sub5 || q.af_sub5 || link.sub_param_5 || null;

        const deeplinkUrl = q.aka_dp || q.af_dp || q.deep_link_value || link.default_deeplink_url || null;

        const touchId = uuidv4();
        const fingerprintHash = buildFingerprintHash(
            ip,
            deviceInfo.platform,
            deviceInfo.osVersion,
            deviceInfo.deviceModel
        );

        const touchPayload = {
            touch_id: touchId,
            slug,
            touch_type: 'click',
            touch_time: new Date().toISOString(),
            media_source: mediaSource,
            channel,
            campaign,
            campaign_id: campaignId,
            adset,
            adset_id: adsetId,
            ad,
            ad_id: adId,
            sub_param_1: subParam1,
            sub_param_2: subParam2,
            sub_param_3: subParam3,
            sub_param_4: subParam4,
            sub_param_5: subParam5,
            deeplink_url: deeplinkUrl,
            idfa,
            idfv,
            ip,
            platform: deviceInfo.platform,
            os_version: deviceInfo.osVersion,
            device_model: deviceInfo.deviceModel,
            fingerprint_hash: fingerprintHash,
        };

        // 3. Lưu cache Redis (touch lưu 7 ngày, fingerprint lưu 2 giờ)
        await Promise.all([
            redis.set(`touch:${touchId}`, JSON.stringify(touchPayload), 'EX', 86400 * 7),
            redis.set(`fp:${fingerprintHash}`, touchId, 'EX', 7200),
        ]);

        // 4. Ghi log vào PostgreSQL
        await pool.query(
            `INSERT INTO touch_logs (
                touch_id, slug, touch_type, engagement_type,
                partner, media_source, channel, campaign, campaign_id,
                adset, adset_id, ad, ad_id, ad_type, site_id, sub_site_id, keywords, keyword_id,
                sub_param_1, sub_param_2, sub_param_3, sub_param_4, sub_param_5,
                deeplink_url, original_url, http_referrer,
                ip, user_agent, platform, os_version, device_model, device_type,
                advertising_id, idfa, idfv, oaid, fingerprint_hash
            ) VALUES (
                $1, $2, 'click', $3,
                $4, $5, $6, $7, $8,
                $9, $10, $11, $12, $13, $14, $15, $16, $17,
                $18, $19, $20, $21, $22,
                $23, $24, $25,
                $26, $27, $28, $29, $30, $31,
                $32, $33, $34, $35, $36
            )`,
            [
                touchId,
                slug,
                deviceInfo.platform === 'desktop' ? 'web_fallback' : 'click_to_app_store',
                q.partner || null,
                mediaSource,
                channel,
                campaign,
                campaignId,
                adset,
                adsetId,
                ad,
                adId,
                adType,
                siteId,
                subSiteId,
                keywords,
                keywordId,
                subParam1,
                subParam2,
                subParam3,
                subParam4,
                subParam5,
                deeplinkUrl,
                originalUrl,
                httpReferrer,
                ip,
                ua,
                deviceInfo.platform,
                deviceInfo.osVersion,
                deviceInfo.deviceModel,
                deviceInfo.deviceType,
                advertisingId,
                idfa,
                idfv,
                oaid,
                fingerprintHash,
            ]
        );

        // 5. Xử lý Store target & In-App Browser (Zalo, Facebook, Instagram, TikTok)
        let storeTarget = link.web_fallback_url;
        if (deviceInfo.platform === 'android') {
            const refEncoded = encodeURIComponent(`touch_id=${touchId}`);
            const sep = link.android_store_url.includes('?') ? '&' : '?';
            storeTarget = `${link.android_store_url}${sep}referrer=${refEncoded}`;
        } else if (deviceInfo.platform === 'ios') {
            storeTarget = link.ios_store_url;
        }

        const schemeUrl = buildCustomSchemeUrl({
            uriScheme: link.uri_scheme,
            deepLinkUrl: deeplinkUrl,
            slug,
            touchId,
            query: q,
        });

        const shouldUseInterstitial =
            deviceInfo.platform !== 'desktop' && (deviceInfo.isInAppBrowser || akaForceDeeplink);

        if (shouldUseInterstitial) {
            const html = renderInterstitialHtml({
                title: link.og_title || link.app_name,
                description: link.og_description,
                imageUrl: link.og_image_url,
                schemeUrl,
                forceDeeplink: akaForceDeeplink,
                storeUrl: storeTarget,
                webUrl: link.web_fallback_url,
            });
            return res.status(200).send(html);
        }

        return res.redirect(302, storeTarget);
    } catch (err) {
        console.error('Redirect error:', err);
        res.status(500).send('Internal Server Error');
    }
});

app.get('/api/admin/apps', requireDashboardAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT * FROM apps ORDER BY app_name ASC, id ASC'
    );
    return res.json(rows);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/apps', requireDashboardAuth, async (req, res) => {
  const {
    app_id,
    app_name,
    uri_scheme,
    ios_team_id,
    android_sha256,
    default_ios_store_url,
    default_android_store_url,
    default_web_fallback_url,
  } = req.body || {};

  if (!app_id || !app_name) {
    return res.status(400).json({ error: 'app_id and app_name are required' });
  }

  try {
    const { rows } = await pool.query(
      `INSERT INTO apps (
         app_id, app_name, uri_scheme, ios_team_id, android_sha256,
         default_ios_store_url, default_android_store_url, default_web_fallback_url
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (app_id) DO UPDATE SET
         app_name = EXCLUDED.app_name,
         uri_scheme = COALESCE(EXCLUDED.uri_scheme, apps.uri_scheme),
         ios_team_id = COALESCE(EXCLUDED.ios_team_id, apps.ios_team_id),
         android_sha256 = COALESCE(EXCLUDED.android_sha256, apps.android_sha256),
         default_ios_store_url = COALESCE(EXCLUDED.default_ios_store_url, apps.default_ios_store_url),
         default_android_store_url = COALESCE(EXCLUDED.default_android_store_url, apps.default_android_store_url),
         default_web_fallback_url = COALESCE(EXCLUDED.default_web_fallback_url, apps.default_web_fallback_url)
       RETURNING *`,
      [
        app_id.trim(),
        app_name.trim(),
        (uri_scheme || 'aka').trim(),
        ios_team_id ? ios_team_id.trim() : null,
        android_sha256 ? android_sha256.trim() : null,
        default_ios_store_url || null,
        default_android_store_url || null,
        default_web_fallback_url || null,
      ]
    );
    return res.json(rows[0]);
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/touches/latest', requireDashboardAuth, async (req, res) => {
  const { slug, platform } = req.query || {};
  const conditions = ['is_blocked = FALSE'];
  const params = [];

  if (slug) {
    params.push(String(slug).trim());
    conditions.push(`slug = $${params.length}`);
  }
  if (platform) {
    params.push(String(platform).trim().toLowerCase());
    conditions.push(`platform = $${params.length}`);
  }

  try {
    const { rows } = await pool.query(
        `SELECT touch_id, slug, platform, os_version, device_model, ip,
            idfa, idfv, fingerprint_hash, media_source, campaign, touch_time
        FROM touch_logs
        WHERE ${conditions.join(' AND ')}
        ORDER BY touch_time DESC
        LIMIT 1`,
        params
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'No matching touch found' });
    }

    return res.json(rows[0]);
  } catch (err) {
    console.error('GET /api/admin/touches/latest error:', err);
    return res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 4010;
app.listen(PORT, () => {
    console.log(`AKA OneLink server listening on port ${PORT}`);
});