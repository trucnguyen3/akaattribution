const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs/promises');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const CADDY_CUSTOM_DIR = process.env.CADDY_CUSTOM_DIR || '/etc/caddy/custom-domains';
const CADDYFILE_PATH = process.env.CADDYFILE_PATH || '/etc/caddy/Caddyfile';
const APP_UPSTREAM = process.env.APP_UPSTREAM || '127.0.0.1:4010';

const SSL_BASE_DIR = process.env.CUSTOM_SSL_DIR || '/etc/aka-ssl';

// Chỉ cho phép domain hợp lệ (chống path traversal như ../../)
const DOMAIN_REGEX =
    /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

// Dùng memoryStorage để validate xong mới ghi ra đĩa + chmod 0600
const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: 256 * 1024, // 256KB mỗi file PEM/CRT/KEY là dư cho cert + chain + key
        files: 2,
    },
});

/**
 * Tách certificate đầu tiên (leaf cert) nếu file là fullchain gồm nhiều block PEM
 */
function extractFirstPemCert(pemBuffer) {
    const text = pemBuffer.toString('utf8');
    const match = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
    if (!match) {
        throw new Error('Không tìm thấy block CERTIFICATE hợp lệ trong file cert');
    }
    return match[0].trim() + '\n';
}

/**
 * Kiểm tra certificate (leaf + toàn bộ chain nếu có) và private key có khớp nhau không
 */
function validateCertAndKey(certBuffer, keyBuffer) {
    const fullchainText = certBuffer.toString('utf8').trim();
    const keyText = keyBuffer.toString('utf8').trim();

    if (!fullchainText.includes('-----BEGIN CERTIFICATE-----')) {
        throw new Error('File cert không đúng định dạng PEM');
    }

    // Hỗ trợ PKCS#8 (PRIVATE KEY), RSA (RSA PRIVATE KEY), EC (EC PRIVATE KEY)
    if (!/-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/.test(keyText)) {
        throw new Error('File private key không đúng định dạng PEM');
    }

    const leafCertPem = extractFirstPemCert(certBuffer);
    const x509 = new crypto.X509Certificate(leafCertPem);

    // Kiểm tra hiệu lực thời gian của certificate
    const now = Date.now();
    const validFrom = Date.parse(x509.validFrom);
    const validTo = Date.parse(x509.validTo);

    if (Number.isNaN(validTo) || validTo <= now) {
        throw new Error(`Certificate đã hết hạn (${x509.validTo})`);
    }
    if (!Number.isNaN(validFrom) && validFrom > now) {
        throw new Error(`Certificate chưa có hiệu lực (${x509.validFrom})`);
    }

    // Tạo PrivateKeyObject và trích xuất SPKI public key DER để so sánh trực tiếp
    const privateKeyObj = crypto.createPrivateKey({
        key: keyText,
        format: 'pem',
    });

    const certPubKeyDer = x509.publicKey.export({ type: 'spki', format: 'der' });
    const privPubKeyDer = crypto
        .createPublicKey(privateKeyObj)
        .export({ type: 'spki', format: 'der' });

    const certPubHash = crypto.createHash('sha256').update(certPubKeyDer).digest('hex');
    const privPubHash = crypto.createHash('sha256').update(privPubKeyDer).digest('hex');

    if (certPubHash !== privPubHash) {
        throw new Error('Private key không khớp với public key của certificate');
    }

    // Xuất lại private key chuẩn hóa PEM (không kèm passphrase)
    const normalizedKeyPem = privateKeyObj.export({ type: 'pkcs8', format: 'pem' });
    const normalizedChainPem = fullchainText.replace(/\r\n/g, '\n') + '\n';

    return {
        subject: x509.subject,
        issuer: x509.issuer,
        validTo: new Date(validTo).toISOString(),
        fingerprintSha256: x509.fingerprint256,
        normalizedChainPem,
        normalizedKeyPem,
    };
}

/**
 * Sinh nội dung Caddyfile snippet cho 1 branded domain dùng custom SSL
 */
function buildCaddyConfig({ domain, certPath, keyPath, upstream = APP_UPSTREAM }) {
    return `${domain} {
    tls ${certPath} ${keyPath}

    reverse_proxy ${upstream} {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-For {remote_host}
        header_up X-Forwarded-Proto {scheme}
    }
}
`;
}

/**
 * Ghi file .caddy, validate toàn bộ Caddyfile rồi reload.
 * Nếu validate lỗi thì khôi phục file cũ (hoặc xóa file mới) để không làm hỏng Caddy đang chạy.
 */
async function syncAndReloadCaddy({ domain, certPath, keyPath }) {
    await fs.mkdir(CADDY_CUSTOM_DIR, { recursive: true, mode: 0o755 });

    const caddyConfigPath = path.join(CADDY_CUSTOM_DIR, `${domain}.caddy`);
    let previousConfig = null;
    try {
        previousConfig = await fs.readFile(caddyConfigPath, 'utf8');
    } catch {
        previousConfig = null;
    }

    const newConfig = buildCaddyConfig({ domain, certPath, keyPath });
    await fs.writeFile(caddyConfigPath, newConfig, { encoding: 'utf8', mode: 0o644 });

    try {
        // 1. Validate cấu hình Caddy trước khi reload
        await execFileAsync('caddy', ['validate', '--config', CADDYFILE_PATH]);
        // 2. Reload không gián đoạn kết nối
        await execFileAsync('caddy', ['reload', '--config', CADDYFILE_PATH]);
    } catch (err) {
        // Rollback nếu config lỗi
        if (previousConfig !== null) {
            await fs.writeFile(caddyConfigPath, previousConfig, { encoding: 'utf8', mode: 0o644 });
        } else {
            await fs.rm(caddyConfigPath, { force: true });
        }
        const detail = (err.stderr || err.stdout || err.message || '').trim();
        throw new Error(`Lỗi cấu hình/reload Caddy (đã rollback): ${detail}`);
    }

    return caddyConfigPath;
}

/**
 * Factory tạo Express Router cho custom SSL upload
 * Truyền pool và requireDashboardAuth từ server.js vào
 */
function createSslRouter({ pool, requireDashboardAuth }) {
    const router = express.Router();

    /**
     * POST /api/admin/domains/:domain/ssl
     * Form-data fields:
     *  - cert: file certificate / fullchain (.pem, .crt)
     *  - key: file private key (.key, .pem)
     */
    router.post(
        '/domains/:domain/ssl',
        requireDashboardAuth,
        upload.fields([
            { name: 'cert', maxCount: 1 },
            { name: 'key', maxCount: 1 },
        ]),
        async (req, res) => {
            const domain = (req.params.domain || '').toLowerCase().trim();
            if (!DOMAIN_REGEX.test(domain)) {
                return res.status(400).json({ error: 'Tên domain không hợp lệ' });
            }

            const certFile = req.files?.cert?.[0];
            const keyFile = req.files?.key?.[0];

            if (!certFile || !keyFile) {
                return res.status(400).json({
                    error: 'Cần upload đủ cả 2 file: "cert" và "key"',
                });
            }

            try {
                // 1. Kiểm tra domain có tồn tại trong custom_domains không
                const { rows: domainRows } = await pool.query(
                    'SELECT domain FROM custom_domains WHERE domain = $1 LIMIT 1',
                    [domain]
                );
                if (domainRows.length === 0) {
                    return res.status(404).json({ error: 'Branded domain chưa được khai báo' });
                }

                // 2. Validate khớp cert + key + hạn dùng
                const verified = validateCertAndKey(certFile.buffer, keyFile.buffer);

                // 3. Lưu vào thư mục riêng theo domain với quyền chặt cho private key
                const domainDir = path.join(SSL_BASE_DIR, domain);
                await fs.mkdir(domainDir, { recursive: true, mode: 0o750 });

                const certPath = path.join(domainDir, 'fullchain.pem');
                const keyPath = path.join(domainDir, 'privkey.pem');

                await fs.writeFile(certPath, verified.normalizedChainPem, {
                    encoding: 'utf8',
                    mode: 0o644,
                });
                await fs.writeFile(keyPath, verified.normalizedKeyPem, {
                    encoding: 'utf8',
                    mode: 0o600,
                });
                await fs.chmod(keyPath, 0o600);
                
                // 3.5. Sinh file .caddy, validate và reload Caddy
                const caddyConfigPath = await syncAndReloadCaddy({
                    domain,
                    certPath,
                    keyPath,
                });

                // 4. Cập nhật trạng thái SSL trong PostgreSQL
                const { rows: updatedRows } = await pool.query(
                    `UPDATE custom_domains
                    SET ssl_mode = 'custom',
                        cert_path = $2,
                        key_path = $3,
                        ssl_expires_at = $4,
                        ssl_status = 'active',
                        verified_at = COALESCE(verified_at, NOW())
                    WHERE domain = $1
                    RETURNING domain, ssl_mode, ssl_status, cert_path, ssl_expires_at, verified_at`,
                    [domain, certPath, keyPath, verified.validTo]
                );

                return res.json({
                    ok: true,
                    domain: updatedRows[0],
                    caddy_config_path: caddyConfigPath,
                    cert_info: {
                        subject: verified.subject,
                        issuer: verified.issuer,
                        valid_to: verified.validTo,
                        fingerprint_sha256: verified.fingerprintSha256,
                    },
                });
            } catch (err) {
                return res.status(400).json({
                    ok: false,
                    error: err.message || 'Không thể xác thực hoặc lưu SSL',
                });
            }
        }
    );

    return router;
}

module.exports = {
    createSslRouter,
    validateCertAndKey,
};
