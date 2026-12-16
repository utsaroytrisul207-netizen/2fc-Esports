import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import admin from 'firebase-admin';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SERVER_DIR = path.dirname(fileURLToPath(import.meta.url));
const EMAIL_LOGO_PATH = path.join(SERVER_DIR, 'assets', '2fc-email-logo.jpg');
const EMAIL_LOGO_BASE64 = fs.readFileSync(EMAIL_LOGO_PATH).toString('base64');

// ==========================================
// GLOBAL REQUEST LOGGER
// ==========================================

app.use((req, res, next) => {
  console.log(`[REQUEST] ${new Date().toISOString()} | ${req.method} | ${req.originalUrl}`);

  res.on('finish', () => {
    console.log(`[RESPONSE] ${req.method} ${req.originalUrl} | Status: ${res.statusCode}`);
  });

  next();
});

const OTP_TTL_MS = 60_000;
const RESEND_COOLDOWN_MS = 60_000;
const RESET_SESSION_TTL_MS = 10 * 60_000;
const MAX_OTP_ATTEMPTS = 5;

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable: ${name}`);
  return value;
}

function parseAllowedOrigins() {
  const raw = process.env.ALLOWED_ORIGINS || '*';
  return raw === '*' ? true : raw.split(',').map(v => v.trim()).filter(Boolean);
}

app.disable('x-powered-by');
app.use(cors({
  origin: parseAllowedOrigins(),
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  maxAge: 86400
}));
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

if (!admin.apps.length) {
  const raw = required('FIREBASE_SERVICE_ACCOUNT_JSON');
  let serviceAccount;
  try {
    serviceAccount = JSON.parse(raw);
  } catch {
    throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON is not valid JSON.');
  }
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
  console.log('Main Firebase project (users + shared data):', serviceAccount.project_id);
}

const db = admin.firestore();
const auth = admin.auth();

// ADMIN AUTH PROJECT (fc-admin-fe667) - used ONLY to verify Admin login tokens.
// Shared tournament data still lives in the main Firestore above (db).
let adminAuth = null;
try {
  const adminRaw = process.env.ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON;
  if (adminRaw) {
    const adminServiceAccount = JSON.parse(adminRaw);
    const adminAuthApp = admin.initializeApp(
      { credential: admin.credential.cert(adminServiceAccount) },
      'adminAuth'
    );
    adminAuth = adminAuthApp.auth();
    console.log('Admin Firebase project (admin login only):', adminServiceAccount.project_id);
  } else {
    console.error('❌ ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON is missing. Admin login verification is disabled.');
  }
} catch (error) {
  console.error('❌ ADMIN_FIREBASE_SERVICE_ACCOUNT_JSON is invalid:', error.message);
}
const resendApiKey = required('RESEND_API_KEY');
const resendFrom = required('RESEND_FROM');

async function sendEmail({ to, subject, text, html, attachments = [] }) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${resendApiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: resendFrom,
      to: [to],
      subject,
      text,
      html,
      ...(attachments.length ? { attachments } : {})
    })
  });

  if (!response.ok) {
    const details = await response.text().catch(() => '');
    throw new Error(`Resend email error (${response.status}): ${details || response.statusText}`);
  }
}

function normalizeEmail(v) {
  return String(v || '').trim().toLowerCase();
}

function validGmail(email) {
  return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com$/i.test(email);
}

function validPhone(phone) {
  return /^\+?[0-9][0-9\s-]{7,18}$/.test(String(phone || '').trim());
}

function normalizePhone(phone) {
  return String(phone || '').trim().replace(/[\s-]/g, '');
}

function randomOtp() {
  return String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
}

function hash(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function randomToken() {
  return crypto.randomBytes(32).toString('hex');
}

function now() {
  return Date.now();
}

function buildOtpEmailHtml({ title, subtitle, otp, validityText, securityText, footerText }) {
  // Email clients block JavaScript clipboard buttons. The clearly labelled code
  // line is intentionally selectable and remains easy for Gmail/Android OTP copy.
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:24px 10px;background:#eef1f6;font-family:Arial,Helvetica,sans-serif;color:#172033;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0" width="100%" style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:20px;overflow:hidden;border:1px solid #e1e5ec;">
<tr><td style="padding:26px 24px 22px;text-align:center;background:#090f1d;background-image:linear-gradient(135deg,#090f1d,#24100e);">
<img src="cid:2fc-email-logo" width="116" height="116" alt="2FC E-SPORTS Logo" style="display:block;width:116px;height:116px;object-fit:cover;border:2px solid #d7a64b;border-radius:20px;margin:0 auto 14px;">
<div style="font-size:22px;line-height:1.25;font-weight:900;letter-spacing:1.3px;color:#ffffff;">2FC <span style="color:#ffc857;">E-SPORTS</span></div>
<div style="font-size:10px;letter-spacing:3px;color:#d8b875;margin-top:7px;">PLAY&nbsp; • &nbsp;GRIND&nbsp; • &nbsp;GROW</div>
</td></tr>
<tr><td style="padding:30px 26px 10px;text-align:center;">
<div style="display:inline-block;padding:7px 13px;border-radius:30px;background:#fff4e5;color:#9c5b12;font-size:10px;font-weight:800;letter-spacing:1.5px;">SECURE ACCOUNT VERIFICATION</div>
<h1 style="margin:17px 0 8px;font-size:24px;line-height:1.25;color:#111827;">${title}</h1>
<p style="margin:0;color:#687386;font-size:14px;line-height:1.7;">${subtitle}</p>
</td></tr>
<tr><td style="padding:22px 26px 10px;">
<div style="padding:22px 16px 20px;text-align:center;background:#fff9ef;border:1px solid #f0d7a9;border-radius:16px;">
<div style="font-size:11px;font-weight:800;letter-spacing:1.8px;color:#8b6427;margin-bottom:12px;">YOUR 6-DIGIT VERIFICATION CODE</div>
<div style="font-size:0;line-height:0;"><span style="display:inline-block;padding:14px 18px;border-radius:12px;background:#ffffff;border:1px solid #e8c98d;color:#171717;font-size:27px;line-height:1.2;font-weight:900;letter-spacing:7px;">${otp}</span></div>
<div style="margin-top:13px;font-size:13px;line-height:1.5;font-weight:800;color:#9b5a0b;">COPY CODE: <span style="color:#172033;letter-spacing:1.5px;">${otp}</span></div>
</div>
</td></tr>
<tr><td style="padding:14px 28px 6px;text-align:center;">
<p style="margin:0;color:#485365;font-size:13px;line-height:1.7;">${validityText}</p>
</td></tr>
<tr><td style="padding:16px 26px 8px;">
<div style="padding:14px 16px;background:#f5f7fa;border-left:4px solid #d69b35;border-radius:9px;color:#596579;font-size:12px;line-height:1.7;"> <strong style="color:#263246;">Security notice</strong><br>${securityText}</div>
</td></tr>
<tr><td style="padding:18px 26px 26px;text-align:center;">
<p style="margin:0;color:#7a8494;font-size:12px;line-height:1.7;">${footerText}</p>
<div style="height:1px;background:#e9edf2;margin:22px 0 14px;"></div>
<div style="font-size:11px;font-weight:800;letter-spacing:1px;color:#a06d22;">2FC E-SPORTS</div>
<div style="font-size:10px;color:#9aa3b1;margin-top:5px;">© 2026 2FC E-SPORTS. All rights reserved.</div>
</td></tr></table>
</body></html>`;
}

function otpLogoAttachment() {
  return [{ filename: '2fc-email-logo.jpg', content: EMAIL_LOGO_BASE64, content_type: 'image/jpeg', content_id: '2fc-email-logo' }];
}

async function sendOtpEmail(email, otp) {
  await sendEmail({
    to: email,
    subject: '2FC E-SPORTS — Password Reset OTP',
    text: `2FC E-SPORTS — Password Reset\n\nYour 6-digit verification code is: ${otp}\nCopy code: ${otp}\n\nThis OTP is valid for 60 seconds. After 5 wrong attempts, it becomes invalid.\n\nIf you did not request a password reset, ignore this email.`,
    html: buildOtpEmailHtml({ title: 'Password Reset', subtitle: 'Use this secure code to reset your 2FC E-SPORTS password.', otp, validityText: 'This code is valid for <strong>60 seconds</strong>. It can be used only once.', securityText: 'After 5 incorrect attempts, this OTP becomes invalid. Never share this code with anyone.', footerText: 'If you did not request a password reset, you can safely ignore this email.' }),
    attachments: otpLogoAttachment()
  });
}

async function sendAccountOtpEmail(email, otp, purpose) {
  const label = purpose === 'EMAIL' ? 'Email Change' : 'Phone Number Connection';
  await sendEmail({
    to: email,
    subject: `2FC E-SPORTS — ${label} OTP`,
    text: `2FC E-SPORTS — ${label}\n\nYour 6-digit verification code is: ${otp}\nCopy code: ${otp}\n\nIt is valid for 60 seconds. This code was sent only to the current registered Gmail on your 2FC account. After an approved email change, future OTPs go to the new Gmail. No OTP/SMS is sent to any phone number.`,
    html: buildOtpEmailHtml({ title: label, subtitle: 'Confirm this account security change with the code below.', otp, validityText: 'This code is valid for <strong>60 seconds</strong>.', securityText: 'This code was sent only to your current registered Gmail. After an approved email change, future OTPs go to the new Gmail. No SMS or phone OTP is sent.', footerText: 'If you did not request this change, do not share the code and contact 2FC support.' }),
    attachments: otpLogoAttachment()
  });
}

async function sendActionOtpEmail(email, otp, action) {
  const actionName = action === 'JOIN_MATCH' ? 'Join Match' : 'Withdraw';
  await sendEmail({
    to: email,
    subject: `2FC E-SPORTS — ${actionName} Verification OTP`,
    text: `2FC E-SPORTS — ${actionName} Verification\n\nYour 6-digit verification code is: ${otp}\nCopy code: ${otp}\n\nThis OTP is valid for 60 seconds and can be used only once. After 5 wrong attempts, it becomes invalid.`,
    html: buildOtpEmailHtml({ title: `${actionName} Verification`, subtitle: `Enter this code to confirm your ${actionName.toLowerCase()} request.`, otp, validityText: 'This code is valid for <strong>60 seconds</strong> and can be used only once.', securityText: 'After 5 incorrect attempts, this OTP becomes invalid. Never share this code with anyone.', footerText: 'If you did not request this action, please ignore this email and secure your account.' }),
    attachments: otpLogoAttachment()
  });
}

async function readBearerIdentity(req, res) {
  const header = String(req.headers.authorization || '');
  const match = header.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    res.status(401).json({ ok: false, message: 'Please login again before verification.' });
    return null;
  }

  try {
    const decoded = await auth.verifyIdToken(match[1]);
    const user = await auth.getUser(decoded.uid);
    return { uid: decoded.uid, authUser: user, decoded };
  } catch (error) {
    console.error('❌ AUTHENTICATION ERROR:', error.message);
    res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    return null;
  }
}

async function findProfileByUid(uid, authUser) {
  let snap = await db.collection('users').where('authUid', '==', uid).limit(1).get();

  if (snap.empty) {
    snap = await db.collection('users').where('googleUid', '==', uid).limit(1).get();
  }

  if (snap.empty && authUser?.email) {
    const direct = await db.collection('users').doc(normalizeEmail(authUser.email)).get();
    if (direct.exists) return direct;
  }

  return snap.empty ? null : snap.docs[0];
}

async function getAccountContext(uid, authUser) {
  const profileSnap = await findProfileByUid(uid, authUser);
  if (!profileSnap) throw new Error('2FC account profile was not found for this login.');

  const data = profileSnap.data() || {};
  const currentEmail = normalizeEmail(authUser?.email || data.email || profileSnap.id);

  if (!validGmail(currentEmail)) {
    throw new Error('The active registered Gmail is missing or invalid. Please contact support.');
  }

  return { profileRef: profileSnap.ref, data, currentEmail };
}

// ==========================================
// ADMIN SESSION VERIFICATION
// ==========================================

const ADMIN_OWNER_UID = String(process.env.ADMIN_OWNER_UID || '').trim();

app.get('/api/admin/session', async (req, res) => {
  try {
    const header = String(req.headers.authorization || '');
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return res.status(401).json({
        ok: false,
        message: 'Please login again before verification.'
      });
    }

    if (!adminAuth) {
      return res.status(500).json({
        ok: false,
        message: 'Admin verification is not configured on the server.'
      });
    }

    let decoded;

    try {
      decoded = await adminAuth.verifyIdToken(match[1], true);
    } catch {
      return res.status(401).json({
        ok: false,
        message: 'Login session expired. Please login again.'
      });
    }

    const user = await adminAuth.getUser(decoded.uid);

    if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
      return res.json({
        ok: true,
        uid: decoded.uid,
        role: 'owner'
      });
    }

    if (!user.email || !user.emailVerified) {
      return res.status(403).json({
        ok: false,
        message: 'Please verify your Gmail before using Admin access.'
      });
    }

    const adminSnap = await db.collection('admins').doc(decoded.uid).get();

    if (!adminSnap.exists) {
      return res.status(403).json({
        ok: false,
        message: 'Admin access has not been approved.'
      });
    }

    const adminData = adminSnap.data() || {};

    if (
      adminData.role !== 'admin' ||
      adminData.active !== true ||
      adminData.status !== 'approved'
    ) {
      return res.status(403).json({
        ok: false,
        message: 'Admin access নেই অথবা account inactive.'
      });
    }

    return res.json({
      ok: true,
      uid: decoded.uid,
      role: 'admin'
    });

  } catch (error) {
    console.error('Admin session verification error:', error);

    return res.status(500).json({
      ok: false,
      message: 'Unable to verify Admin permission right now.'
    });
  }
});

// ==========================================
// ADMIN DATABASE TOKEN
// Gives a verified Admin a Firebase token for the MAIN project's database.
// The token carries admin:true so Firestore Rules can tell Admin apart from Users.
// It uses a separate uid (admin_<uid>) so it can never match a normal user account.
// ==========================================

app.post('/api/admin/firestore-token', async (req, res) => {
  try {
    const header = String(req.headers.authorization || '');
    const match = header.match(/^Bearer\s+(.+)$/i);

    if (!match) {
      return res.status(401).json({ ok: false, message: 'Please login again before verification.' });
    }

    if (!adminAuth) {
      return res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    }

    let decoded;
    try {
      decoded = await adminAuth.verifyIdToken(match[1], true);
    } catch {
      return res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    }

    let role = null;

    if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
      role = 'owner';
    } else {
      const user = await adminAuth.getUser(decoded.uid);

      if (!user.email || !user.emailVerified) {
        return res.status(403).json({ ok: false, message: 'Please verify your Gmail before using Admin access.' });
      }

      const adminSnap = await db.collection('admins').doc(decoded.uid).get();
      const adminData = adminSnap.exists ? (adminSnap.data() || {}) : null;

      if (!adminData || adminData.role !== 'admin' || adminData.active !== true || adminData.status !== 'approved') {
        return res.status(403).json({ ok: false, message: 'Admin access নেই অথবা account inactive.' });
      }

      role = 'admin';
    }

    const token = await auth.createCustomToken('admin_' + decoded.uid, {
      admin: true,
      adminRole: role,
      adminUid: decoded.uid
    });

    return res.json({ ok: true, token, role, uid: decoded.uid });
  } catch (error) {
    console.error('Admin database token error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to create Admin database access right now.' });
  }
});

// ==========================================
// ADMIN PASSWORD RESET LINK
// Sent through the server's own mail system (same one used for OTP),
// only to the Owner or an approved, active Admin.
// The answer is always the same, so nobody can discover which Gmail is an Admin.
// ==========================================

app.post('/api/admin/password-reset/request', async (req, res) => {
  const okMessage = 'যদি এটি অনুমোদিত Admin Gmail হয়, তাহলে Password reset link পাঠানো হয়েছে। Inbox ও Spam দেখুন।';

  try {
    const email = normalizeEmail(req.body?.email);

    if (!validGmail(email)) {
      return res.status(400).json({ ok: false, message: 'সঠিক Gmail লিখুন।' });
    }

    if (!adminAuth) {
      return res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    }

    const ref = db.collection('adminResetRequests').doc(hash(email));
    const previous = await ref.get();
    const lastSentAt = previous.exists ? Number((previous.data() || {}).lastSentAt || 0) : 0;

    if (lastSentAt && now() - lastSentAt < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - lastSentAt)) / 1000);
      return res.status(429).json({ ok: false, message: `আর ${wait} সেকেন্ড পরে আবার চেষ্টা করুন।` });
    }

    await ref.set({ lastSentAt: now() });

    let user = null;
    try {
      user = await adminAuth.getUserByEmail(email);
    } catch (error) {
      if (error.code !== 'auth/user-not-found') throw error;
    }

    if (!user) return res.json({ ok: true, message: okMessage });

    let allowed = !!ADMIN_OWNER_UID && user.uid === ADMIN_OWNER_UID;

    if (!allowed) {
      const snap = await db.collection('admins').doc(user.uid).get();
      const d = snap.exists ? (snap.data() || {}) : null;
      allowed = !!d && d.role === 'admin' && d.active === true && d.status === 'approved';
    }

    if (!allowed) return res.json({ ok: true, message: okMessage });

    const link = await adminAuth.generatePasswordResetLink(email);

    try {
      await sendEmail({
        to: email,
        subject: '2FC E-SPORTS — Admin Password Reset',
        text: `Admin password reset link:\n\n${link}\n\nIf you did not request this, ignore this email.`,
        html: `<div style="font-family:Arial,sans-serif;line-height:1.6"><h2>2FC E-SPORTS — Admin Password Reset</h2><p>Click the button below to choose a new password.</p><p><a href="${link}" style="display:inline-block;background:#f5b301;color:#111;font-weight:800;padding:12px 22px;border-radius:10px;text-decoration:none">Reset Password</a></p><p style="font-size:12px;color:#666">If the button does not work, copy this link into your browser:<br>${link}</p><p style="font-size:12px;color:#666">If you did not request this, ignore this email.</p></div>`
      });
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Admin reset email delivery error:', mailError);
      return res.status(502).json({ ok: false, message: 'Email পাঠানো যায়নি। একটু পরে আবার চেষ্টা করুন।' });
    }

    return res.json({ ok: true, message: okMessage });
  } catch (error) {
    console.error('Admin password reset error:', error);
    return res.status(500).json({ ok: false, message: 'এখন Reset link পাঠানো যাচ্ছে না। একটু পরে চেষ্টা করুন।' });
  }
});

// ==========================================
// HEALTH CHECK
// ==========================================

app.get('/health', (req, res) => {
  res.json({ ok: true, service: '2FC E-SPORTS OTP backend' });
});

// ==========================================
// ACCOUNT EMAIL / PHONE OTP
// ==========================================

// Account changes: OTP is sent to the CURRENT Firebase Auth Gmail.
// When an email change succeeds, the new Gmail becomes the only active OTP destination.

app.post('/api/account-otp/request', async (req, res) => {
  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const purpose = String(req.body?.purpose || '').toUpperCase();
    const targetRaw = String(req.body?.target || '').trim();

    if (!['EMAIL', 'PHONE'].includes(purpose)) {
      return res.status(400).json({ ok: false, message: 'Invalid account change request.' });
    }

    if (purpose === 'EMAIL' && !validGmail(normalizeEmail(targetRaw))) {
      return res.status(400).json({ ok: false, message: 'Enter a valid Gmail address.' });
    }

    if (purpose === 'PHONE' && !validPhone(targetRaw)) {
      return res.status(400).json({ ok: false, message: 'Enter a valid phone number.' });
    }

    const ctx = await getAccountContext(identity.uid, identity.authUser);
    const target = purpose === 'EMAIL' ? normalizeEmail(targetRaw) : normalizePhone(targetRaw);

    if (purpose === 'EMAIL' && target === ctx.currentEmail) {
      return res.status(400).json({ ok: false, message: 'This is already your current Gmail address.' });
    }

    const ref = db.collection('accountChangeOtps').doc(`${identity.uid}_${purpose}`);
    const oldSnap = await ref.get();
    const old = oldSnap.exists ? oldSnap.data() : {};

    if (old.lastSentAt && now() - Number(old.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(old.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    if (purpose === 'EMAIL') {
      const existing = await db.collection('users').where('email', '==', target).limit(1).get();

      if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      const direct = await db.collection('users').doc(target).get();

      if (direct.exists && direct.ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      try {
        const authExisting = await auth.getUserByEmail(target);
        if (authExisting.uid !== identity.uid) {
          return res.status(409).json({ ok: false, message: 'This Gmail is already used by another Firebase account.' });
        }
      } catch (error) {
        if (error.code !== 'auth/user-not-found') throw error;
      }
    } else {
      const existing = await db.collection('users').where('phone', '==', target).limit(1).get();

      if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This phone number is already used by another account.' });
      }
    }

    const otp = randomOtp();
    await sendAccountOtpEmail(ctx.currentEmail, otp, purpose);

    await ref.set({
      uid: identity.uid,
      profilePath: ctx.profileRef.path,
      currentEmail: ctx.currentEmail,
      purpose,
      target,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0
    });

    return res.json({
      ok: true,
      message: `OTP sent to your current registered Gmail: ${ctx.currentEmail}.`
    });

  } catch (error) {
    console.error('Account OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: error.message || 'Unable to send OTP right now.'
    });
  }
});

app.post('/api/account-otp/verify', async (req, res) => {
  let authEmailChanged = false;
  let previousEmail = '';
  let identityUid = '';

  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const purpose = String(req.body?.purpose || '').toUpperCase();
    const targetRaw = String(req.body?.target || '').trim();
    const otp = String(req.body?.otp || '').trim();

    if (!['EMAIL', 'PHONE'].includes(purpose) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const target = purpose === 'EMAIL' ? normalizeEmail(targetRaw) : normalizePhone(targetRaw);
    const ctx = await getAccountContext(identity.uid, identity.authUser);
    const ref = db.collection('accountChangeOtps').doc(`${identity.uid}_${purpose}`);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (
        record.uid !== identity.uid ||
        record.profilePath !== ctx.profileRef.path ||
        record.currentEmail !== ctx.currentEmail ||
        record.purpose !== purpose ||
        record.target !== target
      ) {
        return { status: 403, message: 'Verification session does not match this account or target.' };
      }

      if (Number(record.otpExpiresAt) <= now()) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    if (purpose === 'EMAIL') {
      const existingProfile = await db.collection('users').doc(target).get();

      if (existingProfile.exists && existingProfile.ref.path !== ctx.profileRef.path) {
        return res.status(409).json({ ok: false, message: 'This Gmail is already used by another account.' });
      }

      try {
        const existingAuth = await auth.getUserByEmail(target);

        if (existingAuth.uid !== identity.uid) {
          return res.status(409).json({ ok: false, message: 'This Gmail is already used by another Firebase account.' });
        }
      } catch (error) {
        if (error.code !== 'auth/user-not-found') throw error;
      }

      previousEmail = ctx.currentEmail;
      identityUid = identity.uid;

      await auth.updateUser(identity.uid, { email: target, emailVerified: false });
      authEmailChanged = true;

      const newProfileRef = db.collection('users').doc(target);
      const changeEventRef = db.collection('accountChangeEvents').doc();

      await db.runTransaction(async tx => {
        const oldSnap = await tx.get(ctx.profileRef);
        const newSnap = await tx.get(newProfileRef);

        if (!oldSnap.exists) {
          throw new Error('Account profile changed during email update. Please contact support.');
        }

        if (newSnap.exists && newProfileRef.path !== ctx.profileRef.path) {
          throw new Error('This Gmail is already used by another account.');
        }

        const latest = oldSnap.data() || {};
        const updated = {
          ...latest,
          email: target,
          originalEmail: target,
          immutableEmail: target,
          mailVerified: false,
          emailVerified: false,
          emailChangedAt: admin.firestore.FieldValue.serverTimestamp(),
          profileUpdatedAt: new Date().toISOString(),
          authUid: identity.uid
        };

        tx.set(newProfileRef, updated);
        tx.set(changeEventRef, {
          uid: identity.uid,
          type: 'EMAIL',
          oldValue: previousEmail,
          newValue: target,
          changedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        if (newProfileRef.path !== ctx.profileRef.path) {
          tx.delete(ctx.profileRef);
        }
      });

      return res.json({
        ok: true,
        message: 'Gmail changed successfully. Please log in again using the new Gmail and your existing password.',
        newEmail: target,
        reauthenticationRequired: true
      });
    }

    const existing = await db.collection('users').where('phone', '==', target).limit(1).get();

    if (!existing.empty && existing.docs[0].ref.path !== ctx.profileRef.path) {
      return res.status(409).json({ ok: false, message: 'This phone number is already used by another account.' });
    }

    const changeEventRef = db.collection('accountChangeEvents').doc();

    await db.runTransaction(async tx => {
      const profileSnap = await tx.get(ctx.profileRef);

      if (!profileSnap.exists) {
        throw new Error('Account profile was not found.');
      }

      const previousPhone = normalizePhone(profileSnap.data()?.phone || '');

      tx.set(ctx.profileRef, {
        phone: target,
        phoneVerified: true,
        phoneVerifiedAt: admin.firestore.FieldValue.serverTimestamp(),
        profileUpdatedAt: new Date().toISOString()
      }, { merge: true });

      tx.set(changeEventRef, {
        uid: identity.uid,
        type: 'PHONE',
        oldValue: previousPhone,
        newValue: target,
        changedAt: admin.firestore.FieldValue.serverTimestamp()
      });
    });

    return res.json({
      ok: true,
      message: 'Phone number connected after OTP verification to your current Gmail.'
    });

  } catch (error) {
    if (authEmailChanged && previousEmail && identityUid) {
      try {
        await auth.updateUser(identityUid, { email: previousEmail, emailVerified: false });
      } catch (rollbackError) {
        console.error('Email update rollback failed:', rollbackError);
      }
    }

    console.error('Account OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify and save this change right now.'
    });
  }
});

// ==========================================
// JOIN MATCH / WITHDRAW OTP
// ==========================================

async function requireGoogleIdentity(req, res) {
  const identity = await readBearerIdentity(req, res);
  if (!identity) return null;

  const email = normalizeEmail(identity.decoded.email);

  if (!identity.decoded.email_verified || !validGmail(email)) {
    res.status(403).json({ ok: false, message: 'A verified Gmail account is required.' });
    return null;
  }

  const googleProvider = (identity.authUser.providerData || []).find(p => p.providerId === 'google.com');

  if (!googleProvider) {
    res.status(403).json({ ok: false, message: 'Link a Google account to this 2FC account first.' });
    return null;
  }

  return { uid: identity.uid, email };
}

function validAction(value) {
  return value === 'JOIN_MATCH' || value === 'WITHDRAW';
}

app.post('/api/action-otp/request', async (req, res) => {
  try {
    const identity = await requireGoogleIdentity(req, res);
    if (!identity) return;

    const action = String(req.body?.action || '');

    if (!validAction(action)) {
      return res.status(400).json({ ok: false, message: 'Invalid verification action.' });
    }

    const ref = db.collection('actionVerificationOtps').doc(`${identity.uid}_${action}`);
    const oldSnap = await ref.get();
    const old = oldSnap.exists ? oldSnap.data() : {};

    if (old.lastSentAt && now() - Number(old.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(old.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();
    await sendActionOtpEmail(identity.email, otp, action);

    await ref.set({
      uid: identity.uid,
      email: identity.email,
      action,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0
    });

    return res.json({
      ok: true,
      message: 'Verification OTP sent to your registered Gmail.'
    });

  } catch (error) {
    console.error('Action OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to send verification OTP right now.'
    });
  }
});

app.post('/api/action-otp/verify', async (req, res) => {
  try {
    const identity = await requireGoogleIdentity(req, res);
    if (!identity) return;

    const action = String(req.body?.action || '');
    const otp = String(req.body?.otp || '').trim();

    if (!validAction(action) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const ref = db.collection('actionVerificationOtps').doc(`${identity.uid}_${action}`);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (record.uid !== identity.uid || record.email !== identity.email || record.action !== action) {
        return { status: 403, message: 'Verification session does not match this account.' };
      }

      if (Number(record.otpExpiresAt) <= now()) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({
      ok: true,
      message: 'Gmail OTP verified successfully.'
    });

  } catch (error) {
    console.error('Action OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify OTP right now.'
    });
  }
});

// ==========================================
// ACCOUNT ACTIVATION (REGISTRATION) OTP
// A new account is "pending" until the code sent to its Gmail is entered.
// Accounts without an accountStatus field (all older accounts) count as active.
// ==========================================

function registrationOtpRef(email) {
  return db.collection('registrationOtps').doc(hash(normalizeEmail(email)));
}

async function sendRegistrationOtpEmail(email, otp) {
  await sendEmail({
    to: email,
    subject: '2FC E-SPORTS — Account Activation OTP',
    text: `2FC E-SPORTS — Activate Your Account\n\nYour 6-digit verification code is: ${otp}\nCopy code: ${otp}\n\nThis OTP is valid for 60 seconds. After 5 wrong attempts, it becomes invalid.\n\nIf you did not create this account, ignore this email.`,
    html: buildOtpEmailHtml({ title: 'Activate Your Account', subtitle: 'Welcome to 2FC E-SPORTS. Verify your Gmail to activate your account.', otp, validityText: 'This code is valid for <strong>60 seconds</strong>.', securityText: 'After 5 incorrect attempts, this OTP becomes invalid. Never share this code with anyone.', footerText: 'If you did not create a 2FC E-SPORTS account, you can ignore this email.' }),
    attachments: otpLogoAttachment()
  });
}

async function readAccountForActivation(req, res) {
  const identity = await readBearerIdentity(req, res);
  if (!identity) return null;

  const profileSnap = await findProfileByUid(identity.uid, identity.authUser);

  if (!profileSnap) {
    res.status(404).json({ ok: false, message: '2FC account profile was not found for this login.' });
    return null;
  }

  const data = profileSnap.data() || {};
  const email = normalizeEmail(identity.authUser?.email || data.email || profileSnap.id);

  if (!validGmail(email)) {
    res.status(400).json({ ok: false, message: 'The registered Gmail is missing or invalid.' });
    return null;
  }

  return { identity, profileSnap, data, email };
}

app.post('/api/register-otp/request', async (req, res) => {
  try {
    const account = await readAccountForActivation(req, res);
    if (!account) return;

    if (account.data.accountStatus !== 'pending') {
      return res.status(400).json({ ok: false, message: 'This account is already activated.' });
    }

    const ref = registrationOtpRef(account.email);
    const previous = await ref.get();
    const previousData = previous.exists ? previous.data() : {};

    if (previousData.lastSentAt && now() - Number(previousData.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(previousData.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();

    await ref.set({
      uid: account.identity.uid,
      email: account.email,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    });

    try {
      await sendRegistrationOtpEmail(account.email, otp);
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Activation OTP email delivery error:', mailError);
      return res.status(502).json({
        ok: false,
        message: 'OTP email could not be sent. Please try again.'
      });
    }

    return res.json({ ok: true, message: 'Activation OTP sent to your Gmail.' });
  } catch (error) {
    console.error('Activation OTP request error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to send OTP right now.' });
  }
});

app.post('/api/register-otp/verify', async (req, res) => {
  try {
    const account = await readAccountForActivation(req, res);
    if (!account) return;

    const otp = String(req.body?.otp || '').trim();

    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    if (account.data.accountStatus !== 'pending') {
      return res.status(400).json({ ok: false, message: 'This account is already activated.' });
    }

    const ref = registrationOtpRef(account.email);

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (
        record.email !== account.email ||
        record.uid !== account.identity.uid ||
        Number(record.otpExpiresAt || 0) <= now() ||
        !record.otpHash
      ) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.delete(ref);
      tx.update(account.profileSnap.ref, {
        accountStatus: 'active',
        activatedAt: admin.firestore.FieldValue.serverTimestamp()
      });

      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    await auth.updateUser(account.identity.uid, { emailVerified: true }).catch(error => {
      console.error('Could not mark Auth email as verified:', error.message);
    });

    return res.json({ ok: true, message: 'Account activated successfully.' });
  } catch (error) {
    console.error('Activation OTP verify error:', error);
    return res.status(500).json({ ok: false, message: 'Unable to verify OTP right now.' });
  }
});

// ==========================================
// PASSWORD RESET OTP
// ==========================================

function passwordResetRef(email) {
  return db.collection('passwordResetOtps').doc(hash(normalizeEmail(email)));
}

// Password reset is allowed only for an ACTIVATED account that has a real profile.
// Returns null when allowed, or { status, message } when not allowed.
async function checkResetAllowed(user) {
  const profileSnap = await findProfileByUid(user.uid, user);

  if (!profileSnap) {
    return { status: 404, message: 'No registered 2FC account was found for this Gmail.' };
  }

  if ((profileSnap.data() || {}).accountStatus === 'pending') {
    return {
      status: 403,
      message: 'This account is not activated yet. Please activate it with the code sent to your Gmail first.'
    };
  }

  return null;
}

app.post('/api/password-otp/request', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);

    if (!validGmail(email)) {
      return res.status(400).json({ ok: false, message: 'Enter a valid registered Gmail.' });
    }

    let user;

    try {
      user = await auth.getUserByEmail(email);
    } catch (error) {
      if (error.code === 'auth/user-not-found') {
        return res.status(404).json({
          ok: false,
          message: 'No registered 2FC account was found for this Gmail.'
        });
      }
      throw error;
    }

    const notAllowed = await checkResetAllowed(user);
    if (notAllowed) {
      return res.status(notAllowed.status).json({ ok: false, message: notAllowed.message });
    }

    const ref = passwordResetRef(email);
    const previous = await ref.get();
    const previousData = previous.exists ? previous.data() : {};

    if (previousData.lastSentAt && now() - Number(previousData.lastSentAt) < RESEND_COOLDOWN_MS) {
      const wait = Math.ceil((RESEND_COOLDOWN_MS - (now() - Number(previousData.lastSentAt))) / 1000);
      return res.status(429).json({ ok: false, message: `Please wait ${wait} seconds before requesting another OTP.` });
    }

    const otp = randomOtp();

    const record = {
      uid: user.uid,
      email,
      otpHash: hash(otp),
      otpExpiresAt: now() + OTP_TTL_MS,
      lastSentAt: now(),
      attempts: 0,
      resetTokenHash: null,
      resetExpiresAt: 0,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await ref.set(record);

    try {
      await sendOtpEmail(email, otp);
    } catch (mailError) {
      await ref.delete().catch(() => {});
      console.error('Password OTP email delivery error:', mailError);

      return res.status(502).json({
        ok: false,
        message: 'OTP email could not be sent. Check the mail server configuration and try again.'
      });
    }

    return res.json({
      ok: true,
      message: 'OTP sent to your registered Gmail.'
    });

  } catch (error) {
    console.error('OTP request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to send OTP right now.'
    });
  }
});

app.post('/api/password-otp/verify', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const otp = String(req.body?.otp || '').trim();

    if (!validGmail(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit OTP.' });
    }

    const ref = passwordResetRef(email);
    const resetToken = randomToken();

    const result = await db.runTransaction(async tx => {
      const snap = await tx.get(ref);

      if (!snap.exists) {
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      const record = snap.data() || {};

      if (record.email !== email || Number(record.otpExpiresAt || 0) <= now() || !record.otpHash) {
        tx.delete(ref);
        return { status: 400, message: 'OTP expired. Please request a new OTP.' };
      }

      if (Number(record.attempts || 0) >= MAX_OTP_ATTEMPTS) {
        tx.delete(ref);
        return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
      }

      if (hash(otp) !== record.otpHash) {
        const attempts = Number(record.attempts || 0) + 1;

        if (attempts >= MAX_OTP_ATTEMPTS) {
          tx.delete(ref);
          return { status: 429, message: 'Too many wrong attempts. Please request a new OTP.' };
        }

        tx.update(ref, { attempts });
        return { status: 400, message: `Wrong OTP. ${MAX_OTP_ATTEMPTS - attempts} attempts remaining.` };
      }

      tx.update(ref, {
        otpHash: null,
        otpExpiresAt: 0,
        attempts: 0,
        resetTokenHash: hash(resetToken),
        resetExpiresAt: now() + RESET_SESSION_TTL_MS
      });

      return { status: 200 };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({ ok: true, resetToken });

  } catch (error) {
    console.error('OTP verify error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to verify OTP right now.'
    });
  }
});

app.post('/api/password-otp/reset', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const resetToken = String(req.body?.resetToken || '');
    const newPassword = String(req.body?.newPassword || '');
    const confirmPassword = String(req.body?.confirmPassword || '');

    if (!validGmail(email) || !resetToken) {
      return res.status(400).json({ ok: false, message: 'Invalid reset session.' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ ok: false, message: 'Password must be at least 6 characters.' });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({ ok: false, message: 'Passwords do not match.' });
    }

    const ref = passwordResetRef(email);
    const snap = await ref.get();
    const record = snap.exists ? snap.data() : null;

    if (
      !record?.resetTokenHash ||
      Number(record.resetExpiresAt || 0) <= now() ||
      hash(resetToken) !== record.resetTokenHash
    ) {
      return res.status(400).json({
        ok: false,
        message: 'Reset session expired. Please start again.'
      });
    }

    const user = await auth.getUserByEmail(email);

    const notAllowed = await checkResetAllowed(user);
    if (notAllowed) {
      return res.status(notAllowed.status).json({ ok: false, message: notAllowed.message });
    }

    await auth.updateUser(user.uid, { password: newPassword });

    await db.collection('passwordChangeEvents').add({
      uid: user.uid,
      email,
      changedAt: admin.firestore.FieldValue.serverTimestamp(),
      method: '6-digit-email-otp'
    });

    await ref.delete();

    return res.json({
      ok: true,
      message: 'Password changed successfully. You can now login.'
    });

  } catch (error) {
    console.error('Password reset error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to change password right now.'
    });
  }
});

// ==========================================
// DEPOSIT PAYMENT REQUESTS
// ==========================================

// The payment page reads users/{email}.transactions for its history.
// A new request is stored as PENDING only; wallet balance is never changed.

const DEPOSIT_METHODS = {
  bkash: '01335982376',
  nagad: '01621018516',
  rocket: '018989159682',
  binance: '892202741'
};

app.get('/api/payments/dollar-rate', async (req, res) => {
  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) return;

    const rateSnap = await db.collection('siteSettings')
      .doc('withdrawalDollarRate')
      .get();

    const rate = rateSnap.exists
      ? Number((rateSnap.data() || {}).rate) || 0
      : 0;

    return res.json({ ok: true, rate });
  } catch (error) {
    console.error('Dollar rate request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Unable to load the current dollar rate.'
    });
  }
});

app.post('/api/payments/deposits', async (req, res) => {
  console.log('🔥 DEPOSIT REQUEST RECEIVED');

  try {
    const identity = await readBearerIdentity(req, res);
    if (!identity) {
      console.log('❌ DEPOSIT AUTHENTICATION FAILED');
      return;
    }

    console.log('✅ DEPOSIT USER VERIFIED:', identity.uid);

    const amountBdt = Number(req.body?.amountBdt);
    const method = String(req.body?.method || '').trim().toLowerCase();
    const trxId = String(req.body?.trxId || '').trim();
    const paymentNumber = String(req.body?.paymentNumber || '').trim();

    if (!Number.isSafeInteger(amountBdt) || amountBdt <= 0) {
      return res.status(400).json({
        ok: false,
        message: 'সঠিক Deposit Amount পাওয়া যায়নি।'
      });
    }

    if (!Object.prototype.hasOwnProperty.call(DEPOSIT_METHODS, method)) {
      return res.status(400).json({
        ok: false,
        message: 'Invalid payment method.'
      });
    }

    if (paymentNumber !== DEPOSIT_METHODS[method]) {
      return res.status(400).json({
        ok: false,
        message: 'Payment number does not match the selected method.'
      });
    }

    if (trxId.length < 6 || trxId.length > 160 || /\s/.test(trxId)) {
      return res.status(400).json({
        ok: false,
        message: 'সঠিক Transaction ID দিন (স্পেস ছাড়া, কমপক্ষে ৬ অক্ষর)।'
      });
    }

    const profileSnap = await findProfileByUid(identity.uid, identity.authUser);
    if (!profileSnap) {
      return res.status(404).json({
        ok: false,
        message: '2FC account profile was not found. Please contact support.'
      });
    }

    const profileRef = profileSnap.ref;
    const profileData = profileSnap.data() || {};
    const accountEmail = normalizeEmail(identity.authUser.email || profileData.email || profileRef.id);

    if (!validGmail(accountEmail)) {
      return res.status(400).json({
        ok: false,
        message: 'A valid registered Gmail account is required.'
      });
    }

    const orderNumber = '2FC-DP-' + Date.now().toString(36).toUpperCase()
      + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();

    const deposit = {
      type: 'DEPOSIT',
      category: 'DEPOSIT',
      method,
      amountBdt,
      amount: amountBdt,
      trxId,
      orderNumber,
      paymentNumber,
      status: 'PENDING',
      createdAt: new Date().toISOString(),
      uid: identity.uid,
      email: accountEmail
    };

    await db.runTransaction(async tx => {
      const latestSnap = await tx.get(profileRef);
      if (!latestSnap.exists) {
        throw new Error('2FC account profile was not found.');
      }

      const latest = latestSnap.data() || {};
      const existing = Array.isArray(latest.transactions) ? latest.transactions : [];

      const duplicate = existing.some(item =>
        String(item?.trxId || '').trim().toLowerCase() === trxId.toLowerCase()
        && String(item?.method || '').trim().toLowerCase() === method
      );

      if (duplicate) {
        const error = new Error('এই Transaction ID দিয়ে Payment Request আগেই জমা হয়েছে।');
        error.code = 'DUPLICATE_DEPOSIT';
        throw error;
      }

      tx.update(profileRef, {
        transactions: admin.firestore.FieldValue.arrayUnion(deposit)
      });

      // The Admin Panel and the user's Deposit History both read this collection.
      tx.set(db.collection('deposits').doc(orderNumber), {
        userEmail: accountEmail,
        userName: String(profileData.name || ''),
        uid: identity.uid,
        method,
        amount: amountBdt,
        amountBdt,
        trxId,
        orderNumber,
        paymentNumber,
        status: 'PENDING',
        createdAt: deposit.createdAt
      });
    });

    console.log('Deposit request submitted:', {
      uid: identity.uid,
      method,
      orderNumber
    });

    return res.status(201).json({
      ok: true,
      message: 'Payment request submitted successfully.',
      deposit: {
        orderNumber,
        status: 'PENDING',
        amountBdt,
        method
      }
    });

  } catch (error) {
    if (error.code === 'DUPLICATE_DEPOSIT') {
      return res.status(409).json({ ok: false, message: error.message });
    }

    console.error('Deposit payment request error:', error);
    return res.status(500).json({
      ok: false,
      message: 'Payment request could not be saved. Please try again.'
    });
  }
});

// ==========================================
// ADMIN: DEPOSIT CONFIRMATION (approve / reject / sync)
// ==========================================

// Verifies the Admin Panel login and returns { uid, role }, or answers the request and returns null.
async function requireAdminActor(req, res) {
  const header = String(req.headers.authorization || '');
  const match = header.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    res.status(401).json({ ok: false, message: 'Please login again.' });
    return null;
  }

  if (!adminAuth) {
    res.status(500).json({ ok: false, message: 'Admin verification is not configured on the server.' });
    return null;
  }

  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(match[1], true);
  } catch {
    res.status(401).json({ ok: false, message: 'Login session expired. Please login again.' });
    return null;
  }

  if (ADMIN_OWNER_UID && decoded.uid === ADMIN_OWNER_UID) {
    return { uid: decoded.uid, role: 'owner' };
  }

  const adminUser = await adminAuth.getUser(decoded.uid);

  if (!adminUser.email || !adminUser.emailVerified) {
    res.status(403).json({ ok: false, message: 'Please verify your Gmail before using Admin access.' });
    return null;
  }

  const adminSnap = await db.collection('admins').doc(decoded.uid).get();
  const adminData = adminSnap.exists ? (adminSnap.data() || {}) : null;

  if (!adminData || adminData.role !== 'admin' || adminData.active !== true || adminData.status !== 'approved') {
    res.status(403).json({ ok: false, message: 'Admin access নেই অথবা account inactive.' });
    return null;
  }

  return { uid: decoded.uid, role: 'admin' };
}

function isSameDepositTxn(txn, deposit, id) {
  if (!txn || String(txn.type || '').toUpperCase() !== 'DEPOSIT') return false;

  const order = String(deposit.orderNumber || id);

  if (txn.orderNumber) return String(txn.orderNumber) === order;

  return String(txn.trxId || '').toLowerCase() === String(deposit.trxId || '').toLowerCase()
    && String(txn.method || '').toLowerCase() === String(deposit.method || '').toLowerCase();
}

async function decideDeposit(req, res, approve) {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const id = String(req.params.id || '').trim();
    const reason = String(req.body?.reason || '').trim().slice(0, 300);

    if (!id) {
      return res.status(400).json({ ok: false, message: 'Invalid deposit request.' });
    }

    const depositRef = db.collection('deposits').doc(id);

    const result = await db.runTransaction(async tx => {
      const depositSnap = await tx.get(depositRef);

      if (!depositSnap.exists) {
        return { status: 404, message: 'Deposit request পাওয়া যায়নি।' };
      }

      const deposit = depositSnap.data() || {};

      if (String(deposit.status || 'PENDING').toUpperCase() !== 'PENDING') {
        return { status: 409, message: 'এই Request আগেই process করা হয়েছে।' };
      }

      const email = normalizeEmail(deposit.userEmail || deposit.email);
      const userRef = db.collection('users').doc(email);
      const userSnap = await tx.get(userRef);

      if (!email || !userSnap.exists) {
        return { status: 404, message: 'User পাওয়া যায়নি।' };
      }

      const amount = Number(deposit.amountBdt ?? deposit.amount ?? 0);

      if (approve && !(amount > 0)) {
        return { status: 400, message: 'Deposit amount সঠিক নয়।' };
      }

      const user = userSnap.data() || {};
      const nowIso = new Date().toISOString();
      const list = Array.isArray(user.transactions) ? user.transactions : [];

      const transactions = list.map(txn => {
        if (!isSameDepositTxn(txn, deposit, id)) return txn;

        return approve
          ? { ...txn, status: 'COMPLETED', approvedAt: nowIso, ...(reason ? { approvalReason: reason } : {}) }
          : { ...txn, status: 'REJECTED', rejectedAt: nowIso, ...(reason ? { rejectionReason: reason } : {}) };
      });

      if (approve) {
        tx.update(userRef, {
          balance: admin.firestore.FieldValue.increment(amount),
          transactions
        });

        tx.update(depositRef, {
          status: 'APPROVED',
          approvedAt: nowIso,
          approvedBy: actor.uid,
          ...(reason ? { approvalReason: reason } : {})
        });
      } else {
        tx.update(userRef, { transactions });

        tx.update(depositRef, {
          status: 'REJECTED',
          rejectedAt: nowIso,
          rejectedBy: actor.uid,
          ...(reason ? { rejectionReason: reason } : {})
        });
      }

      return { status: 200, amount };
    });

    if (result.status !== 200) {
      return res.status(result.status).json({ ok: false, message: result.message });
    }

    return res.json({ ok: true, creditedAmountBdt: approve ? result.amount : 0 });
  } catch (error) {
    console.error('Deposit decision error:', error);
    return res.status(500).json({ ok: false, message: 'Deposit update করা যায়নি। আবার চেষ্টা করুন।' });
  }
}

app.post('/api/admin/deposits/:id/approve', (req, res) => decideDeposit(req, res, true));
app.post('/api/admin/deposits/:id/reject', (req, res) => decideDeposit(req, res, false));

// Copies older pending deposit requests (saved only inside a user's profile)
// into the "deposits" collection so they appear in the Admin Panel.
app.post('/api/admin/deposits/sync', async (req, res) => {
  try {
    const actor = await requireAdminActor(req, res);
    if (!actor) return;

    const usersSnap = await db.collection('users').get();
    const items = [];

    usersSnap.forEach(userDoc => {
      const user = userDoc.data() || {};
      const list = Array.isArray(user.transactions) ? user.transactions : [];

      list.forEach(txn => {
        if (
          txn &&
          String(txn.type || '').toUpperCase() === 'DEPOSIT' &&
          String(txn.status || '').toUpperCase() === 'PENDING' &&
          txn.orderNumber
        ) {
          items.push({ email: normalizeEmail(user.email || userDoc.id), name: String(user.name || ''), txn });
        }
      });
    });

    let created = 0;

    for (let i = 0; i < items.length; i += 200) {
      const chunk = items.slice(i, i + 200);
      const refs = chunk.map(item => db.collection('deposits').doc(String(item.txn.orderNumber)));
      const existing = await db.getAll(...refs);
      const batch = db.batch();
      let writes = 0;

      existing.forEach((snap, index) => {
        if (snap.exists) return;

        const { email, name, txn } = chunk[index];
        const amountBdt = Number(txn.amountBdt ?? txn.amount ?? 0);

        batch.set(refs[index], {
          userEmail: email,
          userName: name,
          uid: String(txn.uid || ''),
          method: String(txn.method || ''),
          amount: amountBdt,
          amountBdt,
          trxId: String(txn.trxId || ''),
          orderNumber: String(txn.orderNumber),
          paymentNumber: String(txn.paymentNumber || ''),
          status: 'PENDING',
          createdAt: String(txn.createdAt || new Date().toISOString())
        });

        writes += 1;
      });

      if (writes) {
        await batch.commit();
        created += writes;
      }
    }

    return res.json({ ok: true, created });
  } catch (error) {
    console.error('Deposit sync error:', error);
    return res.status(500).json({ ok: false, message: 'Deposit sync করা যায়নি।' });
  }
});

// ==========================================
// ERROR HANDLER
// ==========================================

app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err);
  res.status(500).json({
    ok: false,
    message: 'Internal server error.'
  });
});

app.listen(PORT, () => {
  console.log(`2FC E-SPORTS OTP backend running on port ${PORT}`);
});
