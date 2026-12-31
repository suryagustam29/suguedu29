import crypto from 'node:crypto';

const ALLOWED_ROLES = ['SuperAdmin', 'Guru', 'Siswa', 'KoordinatorTKA'];

export default function handler(req, res) {
  const clientId = String(process.env.GOOGLE_CLIENT_ID || '').trim();
  const redirectUri = String(process.env.GOOGLE_REDIRECT_URI || '').trim();

  if (!clientId || !redirectUri) {
    res.status(500).setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(
      JSON.stringify({
        ok: false,
        pesan: 'GOOGLE_CLIENT_ID atau GOOGLE_REDIRECT_URI belum diatur di Environment Variables Vercel.',
      })
    );
    return;
  }

  const rawRole = String((req.query && req.query.role) || 'SuperAdmin');
  const role = ALLOWED_ROLES.includes(rawRole) ? rawRole : 'SuperAdmin';
  const nonce = crypto.randomBytes(16).toString('hex');
  const state = `${nonce}.${role}`;

  // Simpan state sementara di cookie HttpOnly untuk validasi CSRF saat callback
  const isProd = process.env.NODE_ENV === 'production' || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader(
    'Set-Cookie',
    `sugu_oauth_state=${encodeURIComponent(state)}; Path=/; Max-Age=600; HttpOnly; SameSite=Lax${isProd ? '; Secure' : ''}`
  );

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    access_type: 'online',
    prompt: 'select_account',
    state,
  });

  res.writeHead(302, { Location: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}` });
  res.end();
}
