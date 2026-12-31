function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  cookieHeader.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  });
  return out;
}

function redirectWithResult(res, payload) {
  const b64 = Buffer.from(JSON.stringify(payload), 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');

  // Hapus cookie state sementara
  res.setHeader('Set-Cookie', 'sugu_oauth_state=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
  res.writeHead(302, { Location: `/#oauth=${b64}` });
  res.end();
}

export default async function handler(req, res) {
  try {
    const { code, state, error } = req.query || {};

    if (error) {
      redirectWithResult(res, { ok: false, pesan: `Login Google dibatalkan: ${error}` });
      return;
    }

    if (!code) {
      redirectWithResult(res, { ok: false, pesan: 'Kode OAuth Google tidak ditemukan.' });
      return;
    }

    const cookies = parseCookies(req.headers.cookie);
    const savedState = cookies.sugu_oauth_state || '';
    if (!state || !savedState || state !== savedState) {
      redirectWithResult(res, { ok: false, pesan: 'Sesi login Google tidak valid atau kedaluwarsa. Silakan ulangi.' });
      return;
    }

    const dotIdx = String(state).lastIndexOf('.');
    const role = dotIdx >= 0 ? String(state).slice(dotIdx + 1) : 'SuperAdmin';

    const clientId = String(process.env.GOOGLE_CLIENT_ID || '').trim();
    const clientSecret = String(process.env.GOOGLE_CLIENT_SECRET || '').trim();
    const redirectUri = String(process.env.GOOGLE_REDIRECT_URI || '').trim();
    const gasUrl = String(process.env.GAS_EXEC_URL || '').trim();
    const apiKey = String(process.env.VERCEL_API_KEY || '').trim();

    if (!clientId || !clientSecret || !redirectUri || !gasUrl || !apiKey) {
      redirectWithResult(res, {
        ok: false,
        pesan: 'Konfigurasi Environment Variables di Vercel belum lengkap.',
      });
      return;
    }

    // 1. Tukar authorization code dengan id_token Google
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(code),
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code',
      }),
    });

    const tokenJson = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenJson.id_token) {
      redirectWithResult(res, {
        ok: false,
        pesan: tokenJson.error_description || tokenJson.error || 'Gagal menukar kode OAuth Google.',
      });
      return;
    }

    // 2. Verifikasi id_token lewat Google tokeninfo
    const infoRes = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(tokenJson.id_token)}`
    );
    const info = await infoRes.json().catch(() => ({}));
    if (!infoRes.ok || info.aud !== clientId || String(info.email_verified) !== 'true') {
      redirectWithResult(res, { ok: false, pesan: 'Token Google tidak valid atau email belum terverifikasi.' });
      return;
    }

    const email = String(info.email || '').trim().toLowerCase();
    const displayName = String(info.name || '').trim();

    // 3. Minta Apps Script (Code.gs) membuat sesi di CacheService & validasi di sheet Pengguna/Guru
    const gasRes = await fetch(gasUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        apiKey,
        fn: 'loginDariVercel',
        args: [email, role, displayName],
      }),
      redirect: 'follow',
    });

    const gasJson = await gasRes.json().catch(() => null);
    if (!gasJson || typeof gasJson !== 'object') {
      redirectWithResult(res, {
        ok: false,
        pesan: `Respons Apps Script bukan JSON (HTTP ${gasRes.status}). Pastikan Web App di-deploy "Anyone".`,
      });
      return;
    }

    redirectWithResult(res, gasJson);
  } catch (err) {
    redirectWithResult(res, { ok: false, pesan: err.message || 'Gagal login dengan Google.' });
  }
}
