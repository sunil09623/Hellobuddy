import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import http from 'node:http';
import bcrypt from 'bcryptjs';
import { randomBytes, randomInt } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { Server } from 'socket.io';
import { Prisma, PrismaClient } from '@prisma/client';
import { z } from 'zod';
import { usernameCandidateFromEmail } from './auth-helpers.js';
import { decideMessageDelivery } from './messaging-policy.js';
import { createOtpCodeSchema, getEmailOtpEnabled, TEST_OTP_CODE } from './otp-mode.js';

const prisma = new PrismaClient();
const app = express();
app.use(cors({ origin: process.env.CLIENT_ORIGIN, credentials: true }));
app.use(express.json({ limit: '2mb' }));
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.CLIENT_ORIGIN, credentials: true } });
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-change-me';
const EMAIL_OTP_ENABLED = getEmailOtpEnabled(process.env);
const EMAIL_OTP_CODE_SCHEMA = createOtpCodeSchema(EMAIL_OTP_ENABLED);
const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏', '🎉', '🔥'] as const;
const ENCRYPTED_MESSAGE_PREFIX = 'hb-e2ee:v1:';
const GROUP_ENCRYPTED_MESSAGE_PREFIX = 'hb-e2ee-group:v1:';
const ENCRYPTED_MESSAGE_SCHEMA = z.string().max(22_040).regex(/^hb-e2ee:v1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22,22000}$/);
const GROUP_ENVELOPES_SCHEMA = z.object({
  version: z.literal(1),
  envelopes: z.record(z.string().min(1), ENCRYPTED_MESSAGE_SCHEMA)
}).strict();
const ENCRYPTION_PUBLIC_KEY_SCHEMA = z.object({
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  y: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
}).strict();
const WRAPPED_PRIVATE_KEY_SCHEMA = z.object({
  version: z.union([z.literal(1), z.literal(2)]),
  iterations: z.number().int().min(100_000).max(1_000_000),
  salt: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  iv: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]{100,512}$/)
}).strict();
const PROFILE_SELECT = {
  id: true,
  email: true,
  username: true,
  phoneNumber: true,
  firstName: true,
  lastName: true,
  gender: true,
  dateOfBirth: true,
  relationshipStatus: true,
  avatarData: true,
  avatarColor: true
} as const;
type AuthUser = { id: string; username: string; email: string };
type ReactionSummary = { emoji: string; count: number; reactedByMe: boolean };
type GroupEnvelopes = z.infer<typeof GROUP_ENVELOPES_SCHEMA>;
const parseGroupEnvelopes = (body: string): GroupEnvelopes | null => {
  if (!body.startsWith(GROUP_ENCRYPTED_MESSAGE_PREFIX)) return null;
  try {
    const parsed: unknown = JSON.parse(body.slice(GROUP_ENCRYPTED_MESSAGE_PREFIX.length));
    const result = GROUP_ENVELOPES_SCHEMA.safeParse(parsed);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
};
async function notifyGroupMembers(conversationId: string, event: string, payload: object) {
  const members = await prisma.conversationMember.findMany({
    where: { conversationId, status: 'ACCEPTED' },
    select: { userId: true }
  });
  for (const member of members) io.to(`user:${member.userId}`).emit(event, payload);
}
const summarizeReactions = (reactions: { emoji: string; userId: string }[], userId: string): ReactionSummary[] => {
  const grouped = new Map<string, { count: number; reactedByMe: boolean }>();
  for (const reaction of reactions) {
    const summary = grouped.get(reaction.emoji) || { count: 0, reactedByMe: false };
    summary.count += 1;
    summary.reactedByMe ||= reaction.userId === userId;
    grouped.set(reaction.emoji, summary);
  }
  return [...grouped.entries()].map(([emoji, summary]) => ({ emoji, ...summary }));
};
const auth = (token?: string): AuthUser | null => {
  if (!token) return null;
  try { return jwt.verify(token, JWT_SECRET) as AuthUser; } catch { return null; }
};
const tokenFor = (u: AuthUser) => jwt.sign(u, JWT_SECRET, { expiresIn: '7d' });
app.get('/health', (_req, res) => res.json({ ok: true }));
app.post('/api/auth/login', async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid login' });
  const user = await prisma.user.findUnique({ where: { email: parsed.data.email.trim().toLowerCase() }, select: { ...PROFILE_SELECT, passwordHash: true } });
  if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) return res.status(401).json({ error: 'Incorrect email or password' });
  const { passwordHash: _passwordHash, ...safeUser } = user; const token = tokenFor({ id: user.id, username: user.username, email: user.email });
  res.cookie('chat_token', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 86400000 }); res.json({ user: safeUser, token });
});
app.get('/api/auth/providers', (_req, res) => res.json({
  google: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
  facebook: Boolean(process.env.FACEBOOK_APP_ID && process.env.FACEBOOK_APP_SECRET)
}));
type EmailConfig = { apiKey: string; from: string };
const getEmailConfig = (): EmailConfig | null => {
  const apiKey = process.env.RESEND_API_KEY?.trim();
  const from = process.env.RESEND_FROM?.trim();
  return apiKey && from ? { apiKey, from } : null;
};
const generateEmailOtpCode = () => EMAIL_OTP_ENABLED ? randomInt(100000, 1000000).toString() : TEST_OTP_CODE;
async function sendEmail(config: EmailConfig, email: string, subject: string, text: string, html: string) {
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ from: config.from, to: [email], subject, text, html }),
    signal: AbortSignal.timeout(15_000)
  });
  if (!response.ok) {
    throw new Error(`Resend API request failed (${response.status}): ${await response.text()}`);
  }
}
async function sendEmailCode(email: string, subject: string, heading: string, code: string) {
  if (!EMAIL_OTP_ENABLED) return true;
  const config = getEmailConfig();
  if (!config) return false;
  await sendEmail(
    config,
    email,
    subject,
    `${heading}: ${code}. The code expires in 10 minutes.`,
    `<p>${heading}: <strong>${code}</strong>.</p><p>The code expires in 10 minutes.</p>`
  );
  return true;
}
async function clearExpiredRegistrationVerifications() {
  await prisma.registrationVerification.deleteMany({ where: { expiresAt: { lte: new Date() } } });
}
app.post('/api/auth/register/request', async (req, res) => {
  const parsed = z.object({
    email: z.string().trim().email().max(254),
    username: z.string().trim().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/),
    password: z.string().min(10).max(100)
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email, username, and password' });
  await clearExpiredRegistrationVerifications();
  const email = parsed.data.email.toLowerCase();
  const username = parsed.data.username.toLowerCase();
  if (await prisma.user.findUnique({ where: { email }, select: { id: true } })) {
    return res.status(409).json({ error: 'An account already uses this email. Reset your password to sign in.' });
  }
  if (await prisma.user.findFirst({ where: { username: { equals: username, mode: 'insensitive' } }, select: { id: true } })) {
    return res.status(409).json({ error: 'That username is already taken' });
  }
  if (await prisma.registrationVerification.findFirst({ where: { username: { equals: username, mode: 'insensitive' }, email: { not: email } }, select: { email: true } })) {
    return res.status(409).json({ error: 'That username is already being used by another registration' });
  }
  const existing = await prisma.registrationVerification.findUnique({ where: { email } });
  if (existing && Date.now() - existing.lastSentAt.getTime() < 60_000) {
    return res.status(429).json({ error: 'Wait before requesting another verification code' });
  }
  const code = generateEmailOtpCode();
  const [passwordHash, codeHash] = await Promise.all([bcrypt.hash(parsed.data.password, 12), bcrypt.hash(code, 10)]);
  try {
    if (!await sendEmailCode(email, 'Verify your HeyBuddy account', 'Your HeyBuddy registration code', code)) {
      return res.status(503).json({ error: 'Email delivery is not configured on the server' });
    }
    await prisma.registrationVerification.upsert({
      where: { email },
      create: { email, username, passwordHash, codeHash, expiresAt: new Date(Date.now() + 10 * 60_000), lastSentAt: new Date() },
      update: { username, passwordHash, codeHash, expiresAt: new Date(Date.now() + 10 * 60_000), lastSentAt: new Date(), attempts: 0 }
    });
    res.json({ message: 'Verification code sent. It expires in 10 minutes.' });
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      return res.status(409).json({ error: 'That username is already being used by another registration' });
    }
    console.error('Unable to request registration verification', error);
    res.status(500).json({ error: 'Unable to send the verification code' });
  }
});
app.post('/api/auth/register/verify', async (req, res) => {
  const parsed = z.object({
    email: z.string().trim().email().max(254),
    code: EMAIL_OTP_CODE_SCHEMA
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter the email address and verification code' });
  const email = parsed.data.email.toLowerCase();
  const pending = await prisma.registrationVerification.findUnique({ where: { email } });
  if (!pending || pending.expiresAt <= new Date()) return res.status(400).json({ error: 'The registration code is invalid or expired' });
  if (pending.attempts >= 5) return res.status(429).json({ error: 'Too many incorrect codes. Request a new code.' });
  if (!await bcrypt.compare(parsed.data.code, pending.codeHash)) {
    await prisma.registrationVerification.update({ where: { email }, data: { attempts: { increment: 1 } } });
    return res.status(400).json({ error: 'The verification code is incorrect' });
  }
  try {
    const user = await prisma.$transaction(async transaction => {
      const created = await transaction.user.create({
        data: { email, username: pending.username, passwordHash: pending.passwordHash },
        select: PROFILE_SELECT
      });
      await transaction.registrationVerification.delete({ where: { email } });
      return created;
    });
    const token = tokenFor({ id: user.id, username: user.username, email: user.email });
    res.cookie('chat_token', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 86400000 });
    res.status(201).json({ user, token });
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      return res.status(409).json({ error: 'That email or username is already in use. If the email exists, reset your password.' });
    }
    console.error('Unable to complete registration', error);
    res.status(500).json({ error: 'Unable to complete registration' });
  }
});
app.post('/api/auth/password-reset/request', async (req, res) => {
  const parsed = z.object({ email: z.string().trim().email().max(254) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email address' });
  const message = 'If an account exists for that email, a password reset code has been sent.';
  const account = await prisma.user.findUnique({ where: { email: parsed.data.email.toLowerCase() }, select: { id: true, email: true } });
  if (!account) return res.json({ message });
  const existing = await prisma.passwordResetVerification.findUnique({ where: { userId: account.id } });
  if (existing && Date.now() - existing.lastSentAt.getTime() < 60_000) return res.json({ message });
  const code = generateEmailOtpCode();
  const codeHash = await bcrypt.hash(code, 10);
  try {
    if (!await sendEmailCode(account.email, 'Reset your HeyBuddy password', 'Your HeyBuddy password reset code', code)) {
      return res.status(503).json({ error: 'Email delivery is not configured on the server' });
    }
    await prisma.passwordResetVerification.upsert({
      where: { userId: account.id },
      create: { userId: account.id, codeHash, expiresAt: new Date(Date.now() + 10 * 60_000), lastSentAt: new Date() },
      update: { codeHash, expiresAt: new Date(Date.now() + 10 * 60_000), lastSentAt: new Date(), attempts: 0 }
    });
    res.json({ message });
  } catch (error) {
    console.error('Unable to request password reset', error);
    res.status(502).json({ error: 'Unable to send the password reset email' });
  }
});
app.post('/api/auth/password-reset/verify', async (req, res) => {
  const parsed = z.object({
    email: z.string().trim().email().max(254),
    code: EMAIL_OTP_CODE_SCHEMA,
    password: z.string().min(10).max(100)
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email, verification code, and password of at least 10 characters' });
  const user = await prisma.user.findUnique({ where: { email: parsed.data.email.toLowerCase() }, select: { id: true } });
  if (!user) return res.status(400).json({ error: 'The reset code is invalid or expired' });
  const verification = await prisma.passwordResetVerification.findUnique({ where: { userId: user.id } });
  if (!verification || verification.expiresAt <= new Date()) return res.status(400).json({ error: 'The reset code is invalid or expired' });
  if (verification.attempts >= 5) return res.status(429).json({ error: 'Too many incorrect codes. Request a new code.' });
  if (!await bcrypt.compare(parsed.data.code, verification.codeHash)) {
    await prisma.passwordResetVerification.update({ where: { userId: user.id }, data: { attempts: { increment: 1 } } });
    return res.status(400).json({ error: 'The reset code is incorrect' });
  }
  const passwordHash = await bcrypt.hash(parsed.data.password, 12);
  await prisma.$transaction([
    prisma.user.update({ where: { id: user.id }, data: { passwordHash } }),
    prisma.passwordResetVerification.delete({ where: { userId: user.id } })
  ]);
  res.json({ message: 'Password reset successfully. You can now sign in.' });
});
const getOAuthConfig = (provider: 'google' | 'facebook') => {
  const clientId = provider === 'google' ? process.env.GOOGLE_CLIENT_ID : process.env.FACEBOOK_APP_ID;
  const clientSecret = provider === 'google' ? process.env.GOOGLE_CLIENT_SECRET : process.env.FACEBOOK_APP_SECRET;
  if (!clientId || !clientSecret) return null;
  return { clientId, clientSecret };
};
const oauthProvider = (provider: 'google' | 'facebook') => provider === 'google' ? 'GOOGLE' as const : 'FACEBOOK' as const;
const parseCookies = (header = '') => Object.fromEntries(header.split(';').map(part => {
  const separator = part.indexOf('=');
  return separator < 0 ? ['', ''] : [part.slice(0, separator).trim(), part.slice(separator + 1).trim()];
}));
function oauthCallbackUrl(provider: 'google' | 'facebook', req: express.Request) {
  const origin = (process.env.SERVER_ORIGIN || `${req.protocol}://${req.get('host')}`).replace(/\/+$/, '');
  return `${origin}/api/auth/${provider}/callback`;
}
async function findAvailableUsername(email: string) {
  await clearExpiredRegistrationVerifications();
  for (let suffix = 0; suffix < 10_000; suffix += 1) {
    const candidate = usernameCandidateFromEmail(email, suffix);
    const [existingUser, pendingRegistration] = await Promise.all([
      prisma.user.findFirst({ where: { username: { equals: candidate, mode: 'insensitive' } }, select: { id: true } }),
      prisma.registrationVerification.findFirst({ where: { username: { equals: candidate, mode: 'insensitive' } }, select: { email: true } })
    ]);
    if (!existingUser && !pendingRegistration) return candidate;
  }
  throw new Error('Unable to allocate a unique username');
}
app.get('/api/auth/google/start', (req, res) => beginOAuth('google', req, res));
app.get('/api/auth/facebook/start', (req, res) => beginOAuth('facebook', req, res));
function beginOAuth(provider: 'google' | 'facebook', req: express.Request, res: express.Response) {
  const config = getOAuthConfig(provider);
  if (!config) return res.status(503).json({ error: `${provider} sign-in is not configured` });
  const state = randomBytes(32).toString('base64url');
  const cookieName = `oauth_state_${provider}`;
  res.cookie(cookieName, state, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 10 * 60_000 });
  const callback = oauthCallbackUrl(provider, req);
  const authorizeUrl = provider === 'google'
    ? new URL('https://accounts.google.com/o/oauth2/v2/auth')
    : new URL('https://www.facebook.com/v19.0/dialog/oauth');
  authorizeUrl.searchParams.set('client_id', config.clientId);
  authorizeUrl.searchParams.set('redirect_uri', callback);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('scope', provider === 'google' ? 'openid email profile' : 'email,public_profile');
  authorizeUrl.searchParams.set('state', state);
  res.redirect(authorizeUrl.toString());
}
app.get('/api/auth/google/callback', (req, res) => void finishOAuth('google', req, res));
app.get('/api/auth/facebook/callback', (req, res) => void finishOAuth('facebook', req, res));
async function finishOAuth(provider: 'google' | 'facebook', req: express.Request, res: express.Response) {
  const clientOrigin = (process.env.CLIENT_ORIGIN || '').replace(/\/+$/, '');
  const redirectFailure = () => res.redirect(`${clientOrigin}/#oauth_error=Sign-in%20could%20not%20be%20completed`);
  const cookies = parseCookies(req.headers.cookie);
  const cookieName = `oauth_state_${provider}`;
  const state = typeof req.query.state === 'string' ? req.query.state : '';
  if (!state || !cookies[cookieName] || state !== cookies[cookieName]) return redirectFailure();
  res.clearCookie(cookieName, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
  if (typeof req.query.code !== 'string' || req.query.error) return redirectFailure();
  const config = getOAuthConfig(provider);
  if (!config) return redirectFailure();
  try {
    const redirectUri = oauthCallbackUrl(provider, req);
    const tokenUrl = provider === 'google'
      ? 'https://oauth2.googleapis.com/token'
      : 'https://graph.facebook.com/v19.0/oauth/access_token';
    const tokenResponse = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.clientId,
        client_secret: config.clientSecret,
        code: req.query.code,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code'
      })
    });
    const tokenData = await tokenResponse.json() as { access_token?: string; error?: { message?: string } };
    if (!tokenResponse.ok || !tokenData.access_token) throw new Error('OAuth token exchange failed');
    const userInfoUrl = provider === 'google'
      ? 'https://openidconnect.googleapis.com/v1/userinfo'
      : `https://graph.facebook.com/me?fields=id,email,first_name,last_name&access_token=${encodeURIComponent(tokenData.access_token)}`;
    const userInfoResponse = await fetch(userInfoUrl, {
      headers: provider === 'google' ? { Authorization: `Bearer ${tokenData.access_token}` } : undefined
    });
    const userInfo = await userInfoResponse.json() as {
      sub?: string; id?: string; email?: string; email_verified?: boolean;
      given_name?: string; family_name?: string; first_name?: string; last_name?: string;
    };
    if (!userInfoResponse.ok || !userInfo.email || !userInfo.email_verified && provider === 'google') {
      throw new Error('OAuth provider did not return a verified email');
    }
    const providerUserId = provider === 'google' ? userInfo.sub : userInfo.id;
    if (!providerUserId) throw new Error('OAuth provider returned no account identifier');
    const providerName = oauthProvider(provider);
    let account = await prisma.oAuthAccount.findUnique({
      where: { provider_providerUserId: { provider: providerName, providerUserId } },
      include: { user: { select: PROFILE_SELECT } }
    });
    let profile = account?.user;
    if (!profile) {
      const email = userInfo.email.trim().toLowerCase();
      const existingUser = await prisma.user.findUnique({ where: { email }, select: PROFILE_SELECT });
      if (existingUser) {
        await prisma.oAuthAccount.create({ data: { provider: providerName, providerUserId, userId: existingUser.id } });
        profile = existingUser;
      } else {
        const username = await findAvailableUsername(email);
        const passwordHash = await bcrypt.hash(randomBytes(48).toString('hex'), 12);
        profile = await prisma.user.create({
          data: {
            email,
            username,
            passwordHash,
            firstName: userInfo.given_name || userInfo.first_name || null,
            lastName: userInfo.family_name || userInfo.last_name || null,
            oauthAccounts: { create: { provider: providerName, providerUserId } }
          },
          select: PROFILE_SELECT
        });
      }
    }
    const token = tokenFor({ id: profile.id, username: profile.username, email: profile.email });
    res.redirect(`${clientOrigin}/#oauth_token=${encodeURIComponent(token)}`);
  } catch (error) {
    console.error(`Unable to complete ${provider} sign-in`, error);
    redirectFailure();
  }
}
app.get('/api/users/me', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const profile = await prisma.user.findUnique({ where: { id: user.id }, select: PROFILE_SELECT });
  if (!profile) return res.status(404).json({ error: 'Account not found' });
  res.json({ user: profile });
});
app.patch('/api/users/me/password', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    currentPassword: z.string().min(1).max(100),
    newPassword: z.string().min(10).max(100),
    publicKey: ENCRYPTION_PUBLIC_KEY_SCHEMA.optional(),
    wrappedPrivateKey: WRAPPED_PRIVATE_KEY_SCHEMA.optional()
  }).strict().refine(value => Boolean(value.publicKey) === Boolean(value.wrappedPrivateKey)).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter your current password and a new password of at least 10 characters' });
  const record = await prisma.user.findUnique({ where: { id: user.id }, select: { passwordHash: true } });
  if (!record || !await bcrypt.compare(parsed.data.currentPassword, record.passwordHash)) {
    return res.status(400).json({ error: 'Current password is incorrect' });
  }
  const passwordHash = await bcrypt.hash(parsed.data.newPassword, 12);
  try {
    await prisma.$transaction(async transaction => {
      const updated = await transaction.user.updateMany({
        where: { id: user.id, passwordHash: record.passwordHash },
        data: { passwordHash }
      });
      if (updated.count !== 1) throw new Error('PASSWORD_CHANGED');
      if (parsed.data.wrappedPrivateKey) {
        const [encryptionKey] = await transaction.$queryRaw<{ encryptionPublicKey: string | null }[]>`
          SELECT "encryptionPublicKey" FROM "User" WHERE "id" = ${user.id} FOR UPDATE
        `;
        if (!encryptionKey?.encryptionPublicKey) throw new Error('ENCRYPTION_KEY_NOT_FOUND');
        const savedPublicKey = ENCRYPTION_PUBLIC_KEY_SCHEMA.parse(JSON.parse(encryptionKey.encryptionPublicKey));
        if (savedPublicKey.x !== parsed.data.publicKey?.x || savedPublicKey.y !== parsed.data.publicKey?.y) {
          throw new Error('ENCRYPTION_KEY_CHANGED');
        }
        await transaction.$executeRaw`
          UPDATE "User"
          SET "encryptionPrivateKeyBackup" = ${JSON.stringify(parsed.data.wrappedPrivateKey)}
          WHERE "id" = ${user.id}
        `;
      }
    });
  } catch (error) {
    if (error instanceof Error && error.message === 'PASSWORD_CHANGED') return res.status(409).json({ error: 'Password changed in another session. Sign in again.' });
    if (error instanceof Error && error.message === 'ENCRYPTION_KEY_NOT_FOUND') return res.status(409).json({ error: 'Encryption key is not configured for this account' });
    if (error instanceof Error && error.message === 'ENCRYPTION_KEY_CHANGED') return res.status(409).json({ error: 'Encryption key changed. Reload your profile and try again.' });
    console.error('Unable to update password', error);
    return res.status(500).json({ error: 'Unable to update password' });
  }
  res.json({ message: 'Password updated successfully' });
});
app.post('/api/users/me/email-verification/request', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ email: z.string().trim().email().max(254) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email address' });
  const email = parsed.data.email.toLowerCase();
  if (email === user.email.toLowerCase()) return res.status(400).json({ error: 'Enter a different email address' });
  if (EMAIL_OTP_ENABLED && !getEmailConfig()) {
    return res.status(503).json({ error: 'Email verification is not configured on the server' });
  }
  const emailOwner = await prisma.user.findUnique({ where: { email }, select: { id: true } });
  if (emailOwner && emailOwner.id !== user.id) return res.status(409).json({ error: 'That email address is already in use' });
  const previous = await prisma.emailVerification.findUnique({ where: { userId: user.id } });
  const now = new Date();
  if (previous && now.getTime() - previous.lastSentAt.getTime() < 60_000) {
    return res.status(429).json({ error: 'Wait before requesting another verification code' });
  }
  const code = generateEmailOtpCode();
  const codeHash = await bcrypt.hash(code, 10);
  try {
    if (!await sendEmailCode(email, 'Your HeyBuddy verification code', 'Your HeyBuddy email verification code', code)) {
      return res.status(503).json({ error: 'Email verification is not configured on the server' });
    }
    await prisma.emailVerification.upsert({
      where: { userId: user.id },
      create: { userId: user.id, email, codeHash, expiresAt: new Date(now.getTime() + 10 * 60_000), lastSentAt: now },
      update: { email, codeHash, expiresAt: new Date(now.getTime() + 10 * 60_000), lastSentAt: now, attempts: 0, verifiedAt: null, consumedAt: null }
    });
    res.json({ message: 'Verification code sent. It expires in 10 minutes.' });
  } catch (error) {
    console.error('Unable to send email verification code', error);
    res.status(502).json({ error: 'Unable to send the verification email. Try again later.' });
  }
});
app.post('/api/users/me/email-verification/verify', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ email: z.string().trim().email().max(254), code: EMAIL_OTP_CODE_SCHEMA }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter the verification code' });
  const email = parsed.data.email.toLowerCase();
  const record = await prisma.emailVerification.findUnique({ where: { userId: user.id } });
  if (!record || record.email !== email || record.consumedAt || record.expiresAt <= new Date()) {
    return res.status(400).json({ error: 'The verification code is invalid or expired' });
  }
  if (record.attempts >= 5) return res.status(429).json({ error: 'Too many incorrect codes. Request a new code.' });
  if (!(await bcrypt.compare(parsed.data.code, record.codeHash))) {
    await prisma.emailVerification.update({ where: { userId: user.id }, data: { attempts: { increment: 1 } } });
    return res.status(400).json({ error: 'The verification code is incorrect' });
  }
  await prisma.emailVerification.update({ where: { userId: user.id }, data: { verifiedAt: new Date() } });
  res.json({ verified: true });
});
const updateProfile: express.RequestHandler = async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    username: z.string().trim().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/).optional(),
    email: z.string().trim().email().max(254).optional(),
    phoneNumber: z.string().trim().max(24).regex(/^\+?[0-9().\-\s]*$/).nullable().optional(),
    firstName: z.string().trim().max(80).nullable().optional(),
    lastName: z.string().trim().max(80).nullable().optional(),
    gender: z.enum(['FEMALE', 'MALE', 'NON_BINARY', 'OTHER', 'PREFER_NOT_TO_SAY']).nullable().optional(),
    dateOfBirth: z.string().nullable().optional().refine(value => {
      if (value === undefined || value === null) return true;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
      const date = new Date(`${value}T00:00:00.000Z`);
      const today = new Date(`${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`);
      return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value && date <= today;
    }),
    relationshipStatus: z.enum(['SINGLE', 'MARRIED', 'HIDDEN']).nullable().optional(),
    avatarData: z.string().max(1_400_000).regex(/^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/).nullable().optional(),
    avatarColor: z.string().regex(/^#[0-9a-fA-F]{6}$/).optional()
  }).refine(data => Object.keys(data).length > 0).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter valid profile details' });
  const targetEmail = parsed.data.email?.toLowerCase();
  const targetUsername = parsed.data.username?.toLowerCase();
  const emailChanged = targetEmail !== undefined && targetEmail !== user.email.toLowerCase();
  if (emailChanged && !targetEmail) return res.status(400).json({ error: 'Enter a valid email address' });
  if (targetUsername !== undefined) {
    await clearExpiredRegistrationVerifications();
    const [usernameOwner, pendingUsername] = await Promise.all([
      prisma.user.findFirst({ where: { id: { not: user.id }, username: { equals: targetUsername, mode: 'insensitive' } }, select: { id: true } }),
      prisma.registrationVerification.findFirst({ where: { username: { equals: targetUsername, mode: 'insensitive' } }, select: { email: true } })
    ]);
    if (usernameOwner || pendingUsername) return res.status(409).json({ error: 'That username is already in use' });
  }
  try {
    const data: Prisma.UserUpdateInput = {};
    if (targetUsername !== undefined) data.username = targetUsername;
    if (parsed.data.phoneNumber !== undefined) data.phoneNumber = parsed.data.phoneNumber || null;
    if (parsed.data.firstName !== undefined) data.firstName = parsed.data.firstName || null;
    if (parsed.data.lastName !== undefined) data.lastName = parsed.data.lastName || null;
    if (parsed.data.gender !== undefined) data.gender = parsed.data.gender;
    if (parsed.data.dateOfBirth !== undefined) data.dateOfBirth = parsed.data.dateOfBirth ? new Date(`${parsed.data.dateOfBirth}T00:00:00.000Z`) : null;
    if (parsed.data.relationshipStatus !== undefined) data.relationshipStatus = parsed.data.relationshipStatus;
    if (parsed.data.avatarData !== undefined) data.avatarData = parsed.data.avatarData;
    if (parsed.data.avatarColor !== undefined) data.avatarColor = parsed.data.avatarColor;
    if (emailChanged) data.email = targetEmail;
    const updated = await prisma.$transaction(async transaction => {
      if (emailChanged) {
        const verification = await transaction.emailVerification.updateMany({
          where: { userId: user.id, email: targetEmail, verifiedAt: { not: null }, expiresAt: { gt: new Date() }, consumedAt: null },
          data: { consumedAt: new Date() }
        });
        if (verification.count !== 1) throw new Error('EMAIL_VERIFICATION_REQUIRED');
      }
      return transaction.user.update({ where: { id: user.id }, data, select: PROFILE_SELECT });
    });
    res.json({ user: updated, token: tokenFor(updated) });
  } catch (err) {
    if (err instanceof Error && err.message === 'EMAIL_VERIFICATION_REQUIRED') return res.status(400).json({ error: 'Verify the new email address before saving' });
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') return res.status(409).json({ error: 'That username or email address is already in use' });
    console.error('Unable to update profile', err);
    res.status(500).json({ error: 'Unable to update profile' });
  }
};
app.patch('/api/users/me/profile', updateProfile);
app.patch('/api/users/me/username', updateProfile);
app.get('/api/users/me/encryption-key', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const [record] = await prisma.$queryRaw<{
      encryptionPublicKey: string | null;
      encryptionPrivateKeyBackup: string | null;
      encryptionKeyVersion: number;
    }[]>`
      SELECT "encryptionPublicKey", "encryptionPrivateKeyBackup", "encryptionKeyVersion"
      FROM "User" WHERE "id" = ${user.id}
    `;
    if (!record) return res.status(404).json({ error: 'User not found' });
    if (!record.encryptionPublicKey) return res.json({ publicKey: null, keyVersion: record.encryptionKeyVersion });
    const publicKey = ENCRYPTION_PUBLIC_KEY_SCHEMA.parse(JSON.parse(record.encryptionPublicKey));
    const wrappedPrivateKey = record.encryptionPrivateKeyBackup
      ? WRAPPED_PRIVATE_KEY_SCHEMA.parse(JSON.parse(record.encryptionPrivateKeyBackup))
      : null;
    res.json({ publicKey, wrappedPrivateKey, keyVersion: record.encryptionKeyVersion });
  } catch (error) {
    console.error('Unable to load account encryption key', error);
    res.status(500).json({ error: 'Unable to load the encryption key' });
  }
});
app.put('/api/users/me/encryption-key', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    publicKey: ENCRYPTION_PUBLIC_KEY_SCHEMA,
    wrappedPrivateKey: WRAPPED_PRIVATE_KEY_SCHEMA,
    replaceLegacyKey: z.boolean().optional()
  }).strict().safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid account encryption key' });
  try {
    const encodedKey = JSON.stringify(parsed.data.publicKey);
    const encodedBackup = JSON.stringify(parsed.data.wrappedPrivateKey);
    const outcome = await prisma.$transaction(async transaction => {
      const [existing] = await transaction.$queryRaw<{
        encryptionPublicKey: string | null;
        encryptionPrivateKeyBackup: string | null;
        encryptionKeyVersion: number;
      }[]>`
        SELECT "encryptionPublicKey", "encryptionPrivateKeyBackup", "encryptionKeyVersion"
        FROM "User" WHERE "id" = ${user.id} FOR UPDATE
      `;
      if (!existing) return { status: 'missing' as const };
      const getPeerIds = async () => {
        const peerIds = new Set<string>();
        if (existing.encryptionPublicKey) {
          const memberships = await transaction.conversationMember.findMany({
            where: { userId: user.id },
            select: { conversationId: true }
          });
          const peerMembers = await transaction.conversationMember.findMany({
            where: { conversationId: { in: memberships.map(member => member.conversationId) }, userId: { not: user.id } },
            select: { userId: true }
          });
          peerMembers.forEach(member => peerIds.add(member.userId));
          const relatedRequests = await transaction.conversationRequest.findMany({
            where: { OR: [{ requesterId: user.id }, { recipientId: user.id }] },
            select: { requesterId: true, recipientId: true }
          });
          relatedRequests.forEach(request => peerIds.add(request.requesterId === user.id ? request.recipientId : request.requesterId));
        }
        return [...peerIds];
      };
      if (existing.encryptionPrivateKeyBackup) {
        const savedKey = ENCRYPTION_PUBLIC_KEY_SCHEMA.parse(JSON.parse(existing.encryptionPublicKey || 'null'));
        const savedBackup = WRAPPED_PRIVATE_KEY_SCHEMA.parse(JSON.parse(existing.encryptionPrivateKeyBackup));
        const keyMatches = savedKey.x === parsed.data.publicKey.x && savedKey.y === parsed.data.publicKey.y;
        const backupMatches = JSON.stringify(savedBackup) === encodedBackup;
        if (parsed.data.replaceLegacyKey && savedBackup.version === 1 && parsed.data.wrappedPrivateKey.version === 2) {
          const peerIds = await getPeerIds();
          const keyVersion = existing.encryptionKeyVersion + 1;
          await transaction.$executeRaw`
            UPDATE "User"
            SET "encryptionPublicKey" = ${encodedKey},
                "encryptionPrivateKeyBackup" = ${encodedBackup},
                "encryptionKeyVersion" = ${keyVersion}
            WHERE "id" = ${user.id}
          `;
          return { status: 'saved' as const, keyVersion, peerIds };
        }
        if (keyMatches && savedBackup.version === 1 && parsed.data.wrappedPrivateKey.version === 2) {
          await transaction.$executeRaw`
            UPDATE "User"
            SET "encryptionPrivateKeyBackup" = ${encodedBackup}
            WHERE "id" = ${user.id}
          `;
          return { status: 'saved' as const, keyVersion: existing.encryptionKeyVersion, peerIds: [] as string[] };
        }
        return keyMatches && backupMatches
          ? { status: 'saved' as const, keyVersion: existing.encryptionKeyVersion, peerIds: [] as string[] }
          : { status: 'conflict' as const };
      }

      const peerIds = await getPeerIds();
      const keyVersion = existing.encryptionPublicKey ? existing.encryptionKeyVersion + 1 : existing.encryptionKeyVersion;
      await transaction.$executeRaw`
        UPDATE "User"
        SET "encryptionPublicKey" = ${encodedKey},
            "encryptionPrivateKeyBackup" = ${encodedBackup},
            "encryptionKeyVersion" = ${keyVersion}
        WHERE "id" = ${user.id}
      `;
      return { status: 'saved' as const, keyVersion, peerIds };
    });
    if (outcome.status === 'missing') return res.status(404).json({ error: 'User not found' });
    if (outcome.status === 'conflict') return res.status(409).json({ error: 'An account encryption key is already configured and cannot be replaced.' });
    for (const peerId of new Set([...outcome.peerIds, user.id])) {
      io.to(`user:${peerId}`).emit('encryption:key:update', { userId: user.id, keyVersion: outcome.keyVersion });
    }
    res.json({ publicKey: parsed.data.publicKey, keyVersion: outcome.keyVersion });
  } catch (error) {
    console.error('Unable to register encryption public key', error);
    res.status(500).json({ error: 'Unable to register the encryption key' });
  }
});
app.get('/api/users/:id/encryption-key', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const [target] = await prisma.$queryRaw<{ encryptionPublicKey: string | null; encryptionKeyVersion: number }[]>`
      SELECT "encryptionPublicKey", "encryptionKeyVersion"
      FROM "User" WHERE "id" = ${req.params.id}
    `;
    if (!target) return res.status(404).json({ error: 'User not found' });
    if (!target.encryptionPublicKey) return res.status(409).json({ error: 'This contact has not initialized secure messaging yet. Ask them to sign in again.' });
    const publicKey = ENCRYPTION_PUBLIC_KEY_SCHEMA.parse(JSON.parse(target.encryptionPublicKey));
    res.json({ publicKey, keyVersion: target.encryptionKeyVersion });
  } catch (error) {
    console.error('Unable to load contact encryption key', error);
    res.status(500).json({ error: 'Unable to load the contact encryption key' });
  }
});
app.get('/api/public/users/:username', async (req, res) => {
  const parsed = z.string().min(3).max(24).regex(/^[a-zA-Z0-9_]+$/).safeParse(req.params.username);
  if (!parsed.success) return res.status(404).json({ error: 'Profile not found' });
  try {
    const profile = await prisma.user.findUnique({
      where: { username: parsed.data },
      select: { username: true, firstName: true, lastName: true, avatarData: true, avatarColor: true }
    });
    if (!profile) return res.status(404).json({ error: 'Profile not found' });
    res.json({ profile });
  } catch (error) {
    console.error('Unable to load shared profile', error);
    res.status(500).json({ error: 'Unable to load this profile' });
  }
});
app.get('/api/users', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const q = String(req.query.q || '').slice(0, 50);
    const phoneDigits = /^[+\d().\-\s]+$/.test(q) ? q.replace(/\D/g, '') : '';
    const [users, phoneMatches, blocks, memberships] = await Promise.all([
      prisma.user.findMany({
        where: {
          id: { not: user.id },
          OR: [
            { username: { contains: q, mode: 'insensitive' } },
            { email: { contains: q, mode: 'insensitive' } }
          ]
        },
        select: { id: true, username: true },
        take: 50
      }),
      phoneDigits.length >= 3
        ? prisma.$queryRaw<{ id: string; username: string }[]>`
            SELECT "id", "username"
            FROM "User"
            WHERE "id" <> ${user.id}
              AND "phoneNumber" IS NOT NULL
              AND regexp_replace("phoneNumber", '[^0-9]', '', 'g') LIKE ${`%${phoneDigits}%`}
            ORDER BY "username"
            LIMIT 50
          `
        : Promise.resolve([]),
      prisma.userBlock.findMany({ where: { OR: [{ blockerId: user.id }, { blockedId: user.id }] } }),
      prisma.conversationMember.findMany({ where: { userId: user.id, deletedAt: null }, select: { conversationId: true } })
    ]);
    const otherMemberIds = await prisma.conversationMember.findMany({
      where: { conversationId: { in: memberships.map(member => member.conversationId) }, userId: { not: user.id } },
      select: { userId: true }
    });
    const existingContacts = new Set(otherMemberIds.map(member => member.userId));
    const blockedContacts = new Set(blocks.map(block => block.blockerId === user.id ? block.blockedId : block.blockerId));
    const matches = new Map([...users, ...phoneMatches].map(person => [person.id, person]));
    res.json([...matches.values()].filter(person => !blockedContacts.has(person.id) || existingContacts.has(person.id)).slice(0, 30));
  } catch (error) {
    console.error('Unable to search users', error);
    res.status(500).json({ error: 'Unable to search users' });
  }
});
app.post('/api/conversations', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ recipientId: z.string() }).safeParse(req.body); if (!parsed.success || parsed.data.recipientId === user.id) return res.status(400).json({ error: 'Invalid recipient' });
  const recipient = await prisma.user.findUnique({ where: { id: parsed.data.recipientId } }); if (!recipient) return res.status(404).json({ error: 'User not found' });
  const existing = await prisma.conversation.findFirst({ where: { type: 'DIRECT', messages: { some: {} }, members: { every: { userId: { in: [user.id, recipient.id] } } }, OR: [{ request: { is: null } }, { request: { is: { status: 'ACCEPTED' } } }], AND: [{ members: { some: { userId: user.id } } }, { members: { some: { userId: recipient.id } } }] } });
  if (!existing) {
    const block = await prisma.userBlock.findFirst({ where: { OR: [{ blockerId: user.id, blockedId: recipient.id }, { blockerId: recipient.id, blockedId: user.id }] } });
    if (block) return res.status(403).json({ error: 'Messaging is unavailable for this contact' });
    return res.status(409).json({ error: 'Send a conversation request before chatting' });
  }
  const block = await prisma.userBlock.findFirst({ where: { OR: [{ blockerId: user.id, blockedId: recipient.id }, { blockerId: recipient.id, blockedId: user.id }] } });
  if (block) return res.status(403).json({ error: 'Messaging is unavailable for this contact' });
  res.json(existing);
});
app.get('/api/conversations', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const convos = await prisma.conversation.findMany({
    where: {
      members: { some: { userId: user.id, status: 'ACCEPTED' } },
      OR: [
        { type: 'GROUP' },
        { type: 'DIRECT', messages: { some: {} }, OR: [{ request: { is: null } }, { request: { is: { status: 'ACCEPTED' } } }] }
      ]
    },
    include: { members: { include: { user: { select: { id: true, username: true, avatarData: true, avatarColor: true } } } } },
    orderBy: { createdAt: 'desc' }
  });
  const otherIds = convos.filter(convo => convo.type === 'DIRECT').flatMap(convo => convo.members.filter(member => member.userId !== user.id).map(member => member.userId));
  const blocks = await prisma.userBlock.findMany({
    where: { OR: [{ blockerId: user.id, blockedId: { in: otherIds } }, { blockedId: user.id, blockerId: { in: otherIds } }] }
  });
  const unreadCounts = await Promise.all(convos.map(convo => {
    const currentMember = convo.members.find(member => member.userId === user.id);
    if (convo.type === 'GROUP') {
      return prisma.message.count({
        where: {
          conversationId: convo.id,
          senderId: { not: user.id },
          receipts: { some: { userId: user.id, readAt: null } },
          ...(currentMember?.joinedAt ? { createdAt: { gte: currentMember.joinedAt } } : {}),
          ...(currentMember?.clearedAt ? { createdAt: { gt: currentMember.clearedAt } } : {})
        }
      });
    }
    const peerIds = convo.members.filter(member => member.userId !== user.id).map(member => member.userId);
    const blockedByMeIds = blocks.filter(block => block.blockerId === user.id && peerIds.includes(block.blockedId)).map(block => block.blockedId);
    return prisma.message.count({
      where: {
        conversationId: convo.id,
        senderId: { not: user.id },
        receipts: { some: { userId: user.id, readAt: null } },
        OR: [
          { senderId: { notIn: blockedByMeIds } },
          { receipts: { some: { userId: user.id, deliveredAt: { not: null }, readAt: null } } }
        ],
        ...(currentMember?.clearedAt ? { createdAt: { gt: currentMember.clearedAt } } : {})
      }
    });
  }));
  res.json(convos.map((convo, index) => ({
    ...convo,
    unreadCount: unreadCounts[index],
    members: convo.members.map(member => member.userId === user.id ? member : { ...member, clearedAt: null, deletedAt: null }),
    blockedByMe: convo.type === 'DIRECT' && blocks.some(block => block.blockerId === user.id && convo.members.some(member => member.userId === block.blockedId)),
    blockedMe: convo.type === 'DIRECT' && blocks.some(block => block.blockedId === user.id && convo.members.some(member => member.userId === block.blockerId)),
    blocked: convo.type === 'DIRECT' && blocks.some(block => convo.members.some(member => member.userId !== user.id && (member.userId === block.blockedId || member.userId === block.blockerId)))
  })));
});
app.post('/api/groups', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    name: z.string().trim().min(1).max(80),
    icon: z.string().min(1).max(16),
    color: z.string().regex(/^#[0-9A-Fa-f]{6}$/),
    memberIds: z.array(z.string().min(1)).min(1)
  }).strict().safeParse(req.body);
  if (!parsed.success || new Set(parsed.data?.memberIds || []).size !== parsed.data?.memberIds.length || parsed.data?.memberIds.includes(user.id)) {
    return res.status(400).json({ error: 'A name, icon, color, and unique invitees are required' });
  }
  try {
    const invitees = await prisma.user.findMany({
      where: { id: { in: parsed.data.memberIds } },
      select: { id: true }
    });
    if (invitees.length !== parsed.data.memberIds.length) return res.status(404).json({ error: 'One or more invited users were not found' });
    const group = await prisma.conversation.create({
      data: {
        type: 'GROUP',
        name: parsed.data.name,
        icon: parsed.data.icon,
        color: parsed.data.color,
        members: {
          create: [
            { userId: user.id, status: 'ACCEPTED', role: 'ADMIN' },
            ...invitees.map(invitee => ({ userId: invitee.id, status: 'PENDING' as const, role: 'MEMBER' as const }))
          ]
        }
      },
      include: { members: { include: { user: { select: { id: true, username: true, avatarData: true, avatarColor: true } } } } }
    });
    for (const invitee of invitees) io.to(`user:${invitee.id}`).emit('group:invitation:new', { conversationId: group.id });
    res.status(201).json(group);
  } catch (error) {
    console.error('Unable to create group', error);
    res.status(500).json({ error: 'Unable to create group' });
  }
});
app.get('/api/groups/invitations', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const invitations = await prisma.conversationMember.findMany({
      where: { userId: user.id, status: 'PENDING', conversation: { type: 'GROUP' } },
      include: {
        conversation: {
          include: {
            members: {
              where: { status: 'ACCEPTED', role: 'ADMIN' },
              include: { user: { select: { id: true, username: true } } }
            }
          }
        }
      },
      orderBy: { joinedAt: 'desc' }
    });
    res.json(invitations.map(invitation => ({
      id: invitation.conversation.id,
      name: invitation.conversation.name,
      icon: invitation.conversation.icon,
      color: invitation.conversation.color,
      createdAt: invitation.conversation.createdAt,
      admins: invitation.conversation.members.map(member => member.user)
    })));
  } catch (error) {
    console.error('Unable to load group invitations', error);
    res.status(500).json({ error: 'Unable to load group invitations' });
  }
});
app.post('/api/groups/:id/invitation-response', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ accept: z.boolean() }).strict().safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Choose whether to accept this group invitation' });
  const membership = await prisma.conversationMember.findUnique({
    where: { conversationId_userId: { conversationId: req.params.id, userId: user.id } },
    include: { conversation: { select: { type: true } } }
  });
  if (!membership || membership.conversation.type !== 'GROUP' || membership.status !== 'PENDING') {
    return res.status(404).json({ error: 'Group invitation not found' });
  }
  try {
    await prisma.conversationMember.update({
      where: { conversationId_userId: { conversationId: req.params.id, userId: user.id } },
      data: parsed.data.accept
        ? { status: 'ACCEPTED', joinedAt: new Date(), canSend: true }
        : { status: 'DECLINED' }
    });
    io.to(`user:${user.id}`).emit('group:invitation:update', { conversationId: req.params.id });
    if (parsed.data.accept) await notifyGroupMembers(req.params.id, 'group:updated', { conversationId: req.params.id });
    res.json({ ok: true });
  } catch (error) {
    console.error('Unable to respond to group invitation', error);
    res.status(500).json({ error: 'Unable to respond to group invitation' });
  }
});
app.post('/api/groups/:id/invitations', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ userIds: z.array(z.string().min(1)).min(1) }).strict().safeParse(req.body);
  if (!parsed.success || new Set(parsed.data?.userIds || []).size !== parsed.data?.userIds.length || parsed.data?.userIds.includes(user.id)) {
    return res.status(400).json({ error: 'Choose unique users to invite' });
  }
  const admin = await prisma.conversationMember.findFirst({
    where: { conversationId: req.params.id, userId: user.id, status: 'ACCEPTED', role: 'ADMIN', conversation: { type: 'GROUP' } }
  });
  if (!admin) return res.status(403).json({ error: 'Only group admins can invite members' });
  try {
    const [invitees, existing] = await Promise.all([
      prisma.user.findMany({ where: { id: { in: parsed.data.userIds } }, select: { id: true } }),
      prisma.conversationMember.findMany({ where: { conversationId: req.params.id, userId: { in: parsed.data.userIds } } })
    ]);
    if (invitees.length !== parsed.data.userIds.length) return res.status(404).json({ error: 'One or more invited users were not found' });
    const existingById = new Map(existing.map(member => [member.userId, member]));
    const invitedIds: string[] = [];
    await prisma.$transaction(async transaction => {
      for (const invitee of invitees) {
        const membership = existingById.get(invitee.id);
        if (membership?.status === 'ACCEPTED' || membership?.status === 'PENDING') continue;
        if (membership) {
          await transaction.conversationMember.update({
            where: { conversationId_userId: { conversationId: req.params.id, userId: invitee.id } },
            data: { status: 'PENDING', role: 'MEMBER', canSend: true, joinedAt: new Date(), clearedAt: null, deletedAt: null }
          });
        } else {
          await transaction.conversationMember.create({
            data: { conversationId: req.params.id, userId: invitee.id, status: 'PENDING', role: 'MEMBER' }
          });
        }
        invitedIds.push(invitee.id);
      }
    });
    for (const inviteeId of invitedIds) io.to(`user:${inviteeId}`).emit('group:invitation:new', { conversationId: req.params.id });
    await notifyGroupMembers(req.params.id, 'group:updated', { conversationId: req.params.id });
    res.json({ invitedUserIds: invitedIds });
  } catch (error) {
    console.error('Unable to invite group members', error);
    res.status(500).json({ error: 'Unable to invite group members' });
  }
});
app.patch('/api/groups/:id', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    name: z.string().trim().min(1).max(80).optional(),
    icon: z.string().min(1).max(16).optional(),
    color: z.string().regex(/^#[0-9A-Fa-f]{6}$/).optional()
  }).strict().refine(value => Object.keys(value).length > 0).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Provide a valid group name, icon, or color' });
  const admin = await prisma.conversationMember.findFirst({
    where: { conversationId: req.params.id, userId: user.id, status: 'ACCEPTED', role: 'ADMIN', conversation: { type: 'GROUP' } }
  });
  if (!admin) return res.status(403).json({ error: 'Only group admins can edit group details' });
  try {
    const group = await prisma.conversation.update({ where: { id: req.params.id }, data: parsed.data });
    await notifyGroupMembers(group.id, 'group:updated', { conversationId: group.id });
    res.json(group);
  } catch (error) {
    console.error('Unable to edit group', error);
    res.status(500).json({ error: 'Unable to edit group' });
  }
});
app.patch('/api/groups/:id/members/:memberId', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ role: z.enum(['MEMBER', 'ADMIN']).optional(), canSend: z.boolean().optional() })
    .strict().refine(value => Object.keys(value).length > 0).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Provide a valid group role or sending permission' });
  const admin = await prisma.conversationMember.findFirst({
    where: { conversationId: req.params.id, userId: user.id, status: 'ACCEPTED', role: 'ADMIN', conversation: { type: 'GROUP' } }
  });
  if (!admin) return res.status(403).json({ error: 'Only group admins can manage members' });
  const target = await prisma.conversationMember.findUnique({
    where: { conversationId_userId: { conversationId: req.params.id, userId: req.params.memberId } }
  });
  if (!target || target.status !== 'ACCEPTED') return res.status(404).json({ error: 'Group member not found' });
  if (target.role === 'ADMIN' && parsed.data.role === 'MEMBER') {
    const adminCount = await prisma.conversationMember.count({
      where: { conversationId: req.params.id, status: 'ACCEPTED', role: 'ADMIN' }
    });
    if (adminCount <= 1) return res.status(409).json({ error: 'A group must have at least one admin' });
  }
  try {
    await prisma.conversationMember.update({
      where: { conversationId_userId: { conversationId: req.params.id, userId: req.params.memberId } },
      data: parsed.data
    });
    io.to(`user:${req.params.memberId}`).emit('group:updated', { conversationId: req.params.id });
    await notifyGroupMembers(req.params.id, 'group:updated', { conversationId: req.params.id });
    res.json({ ok: true });
  } catch (error) {
    console.error('Unable to update group member', error);
    res.status(500).json({ error: 'Unable to update group member' });
  }
});
app.delete('/api/groups/:id/members/:memberId', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, ''));
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const admin = await prisma.conversationMember.findFirst({
    where: { conversationId: req.params.id, userId: user.id, status: 'ACCEPTED', role: 'ADMIN', conversation: { type: 'GROUP' } }
  });
  if (!admin) return res.status(403).json({ error: 'Only group admins can remove members' });
  const target = await prisma.conversationMember.findUnique({
    where: { conversationId_userId: { conversationId: req.params.id, userId: req.params.memberId } }
  });
  if (!target) return res.status(404).json({ error: 'Group member not found' });
  if (target.status === 'ACCEPTED' && target.role === 'ADMIN') {
    const adminCount = await prisma.conversationMember.count({
      where: { conversationId: req.params.id, status: 'ACCEPTED', role: 'ADMIN' }
    });
    if (adminCount <= 1) return res.status(409).json({ error: 'A group must have at least one admin' });
  }
  try {
    await prisma.$transaction([
      prisma.messageReceipt.deleteMany({ where: { userId: req.params.memberId, message: { conversationId: req.params.id } } }),
      prisma.messageReaction.deleteMany({ where: { userId: req.params.memberId, message: { conversationId: req.params.id } } }),
      prisma.conversationMember.delete({ where: { conversationId_userId: { conversationId: req.params.id, userId: req.params.memberId } } })
    ]);
    io.to(`user:${req.params.memberId}`).emit('group:member:removed', { conversationId: req.params.id });
    await notifyGroupMembers(req.params.id, 'group:updated', { conversationId: req.params.id });
    res.json({ ok: true });
  } catch (error) {
    console.error('Unable to remove group member', error);
    res.status(500).json({ error: 'Unable to remove group member' });
  }
});
app.post('/api/conversations/:id/restore', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const where = { conversationId_userId: { conversationId: req.params.id, userId: user.id } };
  const member = await prisma.conversationMember.findUnique({ where, select: { deletedAt: true, status: true } });
  if (!member || member.status !== 'ACCEPTED') return res.status(403).json({ error: 'Forbidden' });
  if (member.deletedAt) {
    await prisma.conversationMember.update({ where, data: { deletedAt: null } });
    io.to(`user:${user.id}`).emit('conversation:restored', { conversationId: req.params.id });
  }
  res.json({ ok: true });
});
app.delete('/api/conversations/:id/messages', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const where = { conversationId_userId: { conversationId: req.params.id, userId: user.id } };
  const member = await prisma.conversationMember.findUnique({ where, select: { conversationId: true, status: true } });
  if (!member || member.status !== 'ACCEPTED') return res.status(403).json({ error: 'Forbidden' });
  const clearedAt = new Date();
  await prisma.conversationMember.update({ where, data: { clearedAt } });
  io.to(`user:${user.id}`).emit('conversation:cleared', { conversationId: req.params.id, clearedAt: clearedAt.toISOString() });
  res.json({ ok: true, clearedAt: clearedAt.toISOString() });
});
app.delete('/api/conversations/:id', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const conversation = await prisma.conversation.findUnique({
      where: { id: req.params.id },
      select: { id: true, type: true, members: { select: { userId: true } } }
    });
    if (!conversation || !conversation.members.some(member => member.userId === user.id)) return res.status(403).json({ error: 'Forbidden' });
    if (conversation.type === 'GROUP') return res.status(409).json({ error: 'Groups cannot be deleted from this menu' });
    const otherIds = conversation.members.filter(member => member.userId !== user.id).map(member => member.userId);
    await prisma.$transaction(async transaction => {
      await transaction.conversationRequest.deleteMany({
        where: {
          OR: otherIds.flatMap(otherId => [
            { requesterId: user.id, recipientId: otherId },
            { requesterId: otherId, recipientId: user.id }
          ])
        }
      });
      await transaction.conversation.delete({ where: { id: conversation.id } });
    });
    for (const member of conversation.members) {
      io.to(`user:${member.userId}`).emit('conversation:deleted', { conversationId: conversation.id });
    }
    res.json({ ok: true });
  } catch (error) {
    console.error('Unable to delete conversation', error);
    res.status(500).json({ error: 'Unable to delete conversation' });
  }
});
app.get('/api/conversation-requests', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const requests = await prisma.conversationRequest.findMany({
    where: { OR: [{ requesterId: user.id }, { recipientId: user.id }] },
    include: { requester: { select: { id: true, username: true } }, recipient: { select: { id: true, username: true } } },
    orderBy: { createdAt: 'desc' }
  });
  res.json(requests.map(request => request.requesterId === user.id && request.status === 'DECLINED' ? { ...request, status: 'PENDING' } : request));
});
app.post('/api/conversation-requests', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({
    requestId: z.string().uuid(),
    recipientId: z.string().min(1),
    initialMessage: ENCRYPTED_MESSAGE_SCHEMA
  }).safeParse(req.body);
  if (!parsed.success || parsed.data.recipientId === user.id) return res.status(400).json({ error: 'A recipient and first message are required' });
  const [recipient, block, existingConversation, reverseRequest, existingRequest] = await Promise.all([
    prisma.user.findUnique({ where: { id: parsed.data.recipientId }, select: { id: true } }),
    prisma.userBlock.findFirst({ where: { OR: [{ blockerId: user.id, blockedId: parsed.data.recipientId }, { blockerId: parsed.data.recipientId, blockedId: user.id }] } }),
    prisma.conversation.findFirst({ where: { type: 'DIRECT', messages: { some: {} }, OR: [{ request: { is: null } }, { request: { is: { status: 'ACCEPTED' } } }], AND: [{ members: { some: { userId: user.id } } }, { members: { some: { userId: parsed.data.recipientId } } }] } }),
    prisma.conversationRequest.findUnique({ where: { requesterId_recipientId: { requesterId: parsed.data.recipientId, recipientId: user.id } } }),
    prisma.conversationRequest.findUnique({
      where: { requesterId_recipientId: { requesterId: user.id, recipientId: parsed.data.recipientId } },
      include: { requester: { select: { id: true, username: true } }, recipient: { select: { id: true, username: true } } }
    })
  ]);
  if (!recipient) return res.status(404).json({ error: 'User not found' });
  if (block) return res.status(403).json({ error: 'Messaging is unavailable for this contact' });
  if (existingConversation) return res.status(409).json({ error: 'A conversation already exists' });
  if (reverseRequest?.status === 'PENDING') return res.status(409).json({ error: 'This person has already sent you a conversation request' });
  if (existingRequest) {
    const visibleRequest = existingRequest.status === 'DECLINED' ? { ...existingRequest, status: 'PENDING' } : existingRequest;
    return res.status(409).json({ error: 'A conversation request has already been sent', request: visibleRequest });
  }
  try {
    const request = await prisma.conversationRequest.create({
      data: { id: parsed.data.requestId, requesterId: user.id, recipientId: recipient.id, initialMessage: parsed.data.initialMessage },
      include: { requester: { select: { id: true, username: true } }, recipient: { select: { id: true, username: true } } }
    });
    io.to(`user:${recipient.id}`).emit('request:new', { request });
    res.status(201).json(request);
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') return res.status(409).json({ error: 'A conversation request has already been sent' });
    console.error('Unable to create conversation request', err);
    res.status(500).json({ error: 'Unable to send conversation request' });
  }
});
app.post('/api/conversation-requests/:id/accept', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const requestInclude = {
      requester: { select: { id: true, username: true } },
      recipient: { select: { id: true, username: true } },
      conversation: {
        include: {
          members: { include: { user: { select: { id: true, username: true } } } },
          messages: { where: { clientMessageId: `request-${req.params.id}` }, include: { receipts: true } }
        }
      }
    } satisfies Prisma.ConversationRequestInclude;
    let request = await prisma.conversationRequest.findUnique({ where: { id: req.params.id }, include: requestInclude });
    if (!request || request.recipientId !== user.id) return res.status(404).json({ error: 'Conversation request not found' });
    if (request.status === 'DECLINED') return res.status(409).json({ error: 'Conversation request is no longer pending' });
    const clientMessageId = `request-${request.id}`;
    if (request.status === 'ACCEPTED' && request.conversation && request.conversation.messages[0]) {
      return res.json({ request, conversation: request.conversation, message: request.conversation.messages[0] });
    }

    const block = await prisma.userBlock.findFirst({ where: { OR: [{ blockerId: request.requesterId, blockedId: user.id }, { blockerId: user.id, blockedId: request.requesterId }] } });
    if (block) return res.status(403).json({ error: 'Messaging is unavailable for this contact' });

    let conversation = request.conversation;
    let message = conversation?.messages[0] || null;
    if (!message) {
      const messageData = {
        clientMessageId,
        senderId: request.requesterId,
        body: request.initialMessage,
        receipts: { create: { userId: user.id } }
      };
      if (conversation) {
        try {
          message = await prisma.message.create({
            data: { ...messageData, conversationId: conversation.id },
            include: { receipts: true }
          });
        } catch (err) {
          if (!(err instanceof Prisma.PrismaClientKnownRequestError) || err.code !== 'P2002') throw err;
          message = await prisma.message.findUnique({
            where: { senderId_clientMessageId: { senderId: request.requesterId, clientMessageId } },
            include: { receipts: true }
          });
          if (!message) throw err;
        }
      } else {
        try {
          conversation = await prisma.conversation.create({
            data: {
              members: { create: [{ userId: request.requesterId }, { userId: user.id }] },
              messages: { create: messageData }
            },
            include: {
              members: { include: { user: { select: { id: true, username: true } } } },
              messages: { include: { receipts: true } }
            }
          });
          message = conversation.messages[0];
        } catch (err) {
          if (!(err instanceof Prisma.PrismaClientKnownRequestError) || err.code !== 'P2002') throw err;
          const existingMessage = await prisma.message.findUnique({
            where: { senderId_clientMessageId: { senderId: request.requesterId, clientMessageId } },
            include: { receipts: true, conversation: { include: { members: { include: { user: { select: { id: true, username: true } } } }, messages: { where: { clientMessageId }, include: { receipts: true } } } } }
          });
          if (!existingMessage) throw err;
          message = existingMessage;
          conversation = existingMessage.conversation;
        }
      }
    }
    if (!conversation || !message) return res.status(500).json({ error: 'Unable to create conversation' });

    const accepted = await prisma.conversationRequest.updateMany({
      where: { id: request.id, recipientId: user.id, status: 'PENDING' },
      data: { status: 'ACCEPTED', conversationId: conversation.id }
    });
    if (accepted.count) {
      request = { ...request, status: 'ACCEPTED', conversationId: conversation.id, conversation };
    } else {
      request = await prisma.conversationRequest.findUnique({ where: { id: request.id }, include: requestInclude });
    }
    if (!request || request.status !== 'ACCEPTED' || request.conversationId !== conversation.id) {
      if (accepted.count && request?.conversationId !== conversation.id) await prisma.conversation.delete({ where: { id: conversation.id } });
      return res.status(409).json({ error: 'Conversation request is no longer pending' });
    }
    if (accepted.count) {
      const event = { requestId: request.id, status: 'ACCEPTED', conversationId: conversation.id, message };
      io.to(`user:${request.requesterId}`).emit('request:update', event);
      io.to(`user:${user.id}`).emit('request:update', event);
    }
    res.json({ request, conversation, message });
  } catch (err) {
    console.error('Unable to accept conversation request', err);
    res.status(500).json({ error: 'Unable to accept conversation request' });
  }
});
app.post('/api/conversation-requests/:id/decline', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const request = await prisma.conversationRequest.findUnique({ where: { id: req.params.id } });
  if (!request || request.recipientId !== user.id) return res.status(404).json({ error: 'Conversation request not found' });
  if (request.status !== 'PENDING') return res.status(409).json({ error: 'Conversation request is no longer pending' });
  await prisma.conversationRequest.update({ where: { id: request.id }, data: { status: 'DECLINED' } });
  io.to(`user:${user.id}`).emit('request:update', { requestId: request.id, status: 'DECLINED' });
  io.to(`user:${request.requesterId}`).emit('request:update', { requestId: request.id, status: 'DECLINED' });
  res.json({ ok: true });
});
app.get('/api/blocks', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const blocks = await prisma.userBlock.findMany({ where: { blockerId: user.id }, include: { blocked: { select: { id: true, username: true } } }, orderBy: { createdAt: 'desc' } });
  res.json(blocks);
});
app.post('/api/blocks', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const parsed = z.object({ userId: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success || parsed.data.userId === user.id) return res.status(400).json({ error: 'Invalid user' });
  const target = await prisma.user.findUnique({ where: { id: parsed.data.userId }, select: { id: true } });
  if (!target) return res.status(404).json({ error: 'User not found' });
  await prisma.userBlock.upsert({ where: { blockerId_blockedId: { blockerId: user.id, blockedId: target.id } }, create: { blockerId: user.id, blockedId: target.id }, update: {} });
  await prisma.conversationRequest.updateMany({
    where: { OR: [{ requesterId: user.id, recipientId: target.id }, { requesterId: target.id, recipientId: user.id }], status: 'PENDING' },
    data: { status: 'DECLINED' }
  });
  io.to(`user:${target.id}`).emit('block:update', { userId: user.id, blocked: true });
  io.to(`user:${user.id}`).emit('block:update', { userId: target.id, blocked: true });
  res.json({ ok: true });
});
app.delete('/api/blocks/:userId', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const targetId = req.params.userId;
    const delivery = await prisma.$transaction(async transaction => {
      await transaction.userBlock.deleteMany({ where: { blockerId: user.id, blockedId: targetId } });
      const remainingBlock = await transaction.userBlock.findFirst({
        where: { OR: [{ blockerId: user.id, blockedId: targetId }, { blockerId: targetId, blockedId: user.id }] }
      });
      if (remainingBlock) return { pendingMessages: [], deliveredAt: new Date() };
      const pendingMessages = await transaction.message.findMany({
        where: {
          senderId: targetId,
          conversation: {
            type: 'DIRECT',
            AND: [
              { members: { some: { userId: user.id } } },
              { members: { some: { userId: targetId } } }
            ]
          },
          receipts: { some: { userId: user.id, deliveredAt: null } }
        },
        include: { receipts: true },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }]
      });
      if (pendingMessages.length) {
        const deliveredAt = new Date();
        await transaction.messageReceipt.updateMany({
          where: { messageId: { in: pendingMessages.map(message => message.id) }, userId: user.id, deliveredAt: null },
          data: { deliveredAt }
        });
        return { pendingMessages, deliveredAt };
      }
      return { pendingMessages, deliveredAt: new Date() };
    });
    for (const message of delivery.pendingMessages) {
      const update = {
        messageId: message.id,
        conversationId: message.conversationId,
        userId: user.id,
        deliveredAt: delivery.deliveredAt.toISOString(),
        readAt: null
      };
      const deliveredMessage = {
        ...message,
        receipts: message.receipts.map(receipt => receipt.userId === user.id ? { ...receipt, deliveredAt: delivery.deliveredAt } : receipt)
      };
      io.to(`user:${user.id}`).emit('message:new', deliveredMessage);
      io.to(`user:${targetId}`).emit('receipt:update', update);
    }
    io.to(`user:${targetId}`).emit('block:update', { userId: user.id, blocked: false });
    io.to(`user:${user.id}`).emit('block:update', { userId: targetId, blocked: false });
    res.json({ ok: true });
  } catch (error) {
    console.error('Unable to unblock user', error);
    res.status(500).json({ error: 'Unable to unblock user' });
  }
});
app.get('/api/conversations/:id/messages', async (req, res) => {
  const user = auth(req.headers.authorization?.replace(/^Bearer /, '')); if (!user) return res.status(401).json({ error: 'Unauthorized' });
  const convoId = req.params.id;
  const allowed = await prisma.conversationMember.findUnique({
    where: { conversationId_userId: { conversationId: convoId, userId: user.id } },
    include: { conversation: { select: { type: true } } }
  });
  if (!allowed || allowed.deletedAt || allowed.status !== 'ACCEPTED') return res.status(403).json({ error: 'Forbidden' });
  const isGroup = allowed.conversation.type === 'GROUP';
  const before = req.query.before ? new Date(String(req.query.before)) : undefined; const take = Math.min(Number(req.query.limit || 40), 100);
  const earliestVisibleAt = isGroup && allowed.joinedAt > (allowed.clearedAt || new Date(0)) ? allowed.joinedAt : allowed.clearedAt;
  const dateFilter = { ...(before ? { lt: before } : {}), ...(earliestVisibleAt ? { gt: earliestVisibleAt } : {}) };
  const peerMembers = await prisma.conversationMember.findMany({
    where: { conversationId: convoId, userId: { not: user.id }, ...(isGroup ? { status: 'ACCEPTED' } : {}) },
    select: { userId: true }
  });
  const blockedSenders = await prisma.userBlock.findMany({
    where: { blockerId: user.id, blockedId: { in: peerMembers.map(member => member.userId) } },
    select: { blockedId: true }
  });
  const messages = await prisma.message.findMany({
    where: {
      conversationId: convoId,
      ...(Object.keys(dateFilter).length ? { createdAt: dateFilter } : {}),
      ...(!isGroup ? { OR: [
        { senderId: { notIn: blockedSenders.map(block => block.blockedId) } },
        { receipts: { some: { userId: user.id, deliveredAt: { not: null } } } }
      ] } : {})
    },
    orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    take,
    include: {
      receipts: true,
      reactions: { select: { emoji: true, userId: true } },
      replyTo: { select: { id: true, clientMessageId: true, conversationId: true, senderId: true, body: true, createdAt: true } }
    }
  });
  res.json(messages.reverse().map(message => ({ ...message, reactions: summarizeReactions(message.reactions, user.id) })));
});

io.use((socket, next) => { const token = socket.handshake.auth?.token; const user = auth(token); if (!user) return next(new Error('Unauthorized')); socket.data.user = user; next(); });
io.on('connection', socket => {
  const user = socket.data.user as AuthUser; socket.join(`user:${user.id}`);
  socket.on('conversation:join', async payload => {
    const parsed = z.object({ conversationId: z.string().min(1) }).safeParse(payload);
    if (!parsed.success) return;
    const member = await prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId: parsed.data.conversationId, userId: user.id } },
      select: { status: true, deletedAt: true }
    });
    if (member?.status === 'ACCEPTED' && !member.deletedAt) socket.join(`conversation:${parsed.data.conversationId}`);
  });
  socket.on('message:send', async (payload, ack) => {
    const data = z.object({
      clientMessageId: z.string().uuid(),
      conversationId: z.string().min(1),
      body: z.string().min(1).max(2_000_000),
      replyToId: z.string().min(1).optional()
    }).safeParse(payload);
    if (!data.success) return ack?.({ ok: false, error: 'Invalid message' });
    const member = await prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId: data.data.conversationId, userId: user.id } },
      include: { conversation: { select: { type: true } } }
    });
    if (!member || member.status !== 'ACCEPTED' || member.deletedAt) return ack?.({ ok: false, error: 'Forbidden' });
    if (!member.canSend) return ack?.({ ok: false, error: 'An admin has disabled sending messages for your account in this group' });
    try {
      const members = await prisma.conversationMember.findMany({
        where: { conversationId: data.data.conversationId, status: 'ACCEPTED' },
        select: { userId: true }
      });
      const recipientIds = members.filter(conversationMember => conversationMember.userId !== user.id).map(conversationMember => conversationMember.userId);
      if (member.conversation.type === 'GROUP') {
        const groupBody = parseGroupEnvelopes(data.data.body);
        const encryptedRecipients = groupBody ? Object.keys(groupBody.envelopes) : [];
        if (!groupBody || encryptedRecipients.length !== members.length || members.some(conversationMember => !groupBody.envelopes[conversationMember.userId])) {
          return ack?.({ ok: false, error: 'Group message must be encrypted for every accepted member' });
        }
      } else if (!ENCRYPTED_MESSAGE_SCHEMA.safeParse(data.data.body).success) {
        return ack?.({ ok: false, error: 'Invalid encrypted message' });
      }
      if (data.data.replyToId) {
        const replyTarget = await prisma.message.findFirst({
          where: { id: data.data.replyToId, conversationId: data.data.conversationId },
          select: { id: true, createdAt: true }
        });
        if (!replyTarget) return ack?.({ ok: false, error: 'Reply target not found in this conversation' });
        if (member.conversation.type === 'GROUP' && replyTarget.createdAt <= member.joinedAt) {
          return ack?.({ ok: false, error: 'Reply target is not available in your group history' });
        }
      }
      let queuedForUnblock = false;
      if (member.conversation.type === 'DIRECT') {
        const blocks = await prisma.userBlock.findMany({
          where: { OR: [{ blockerId: user.id, blockedId: { in: recipientIds } }, { blockedId: user.id, blockerId: { in: recipientIds } }] }
        });
        const deliveryPolicy = decideMessageDelivery(user.id, recipientIds, blocks);
        if (deliveryPolicy === 'reject') return ack?.({ ok: false, error: 'Messaging is unavailable for this contact' });
        queuedForUnblock = deliveryPolicy === 'queue';
      }
      const message = await prisma.message.upsert({
        where: { senderId_clientMessageId: { senderId: user.id, clientMessageId: data.data.clientMessageId } },
        update: {},
        create: {
          clientMessageId: data.data.clientMessageId,
          conversationId: data.data.conversationId,
          senderId: user.id,
          body: data.data.body,
          replyToId: data.data.replyToId,
          receipts: { create: recipientIds.map(userId => ({ userId })) }
        },
        include: {
          receipts: true,
          replyTo: { select: { id: true, clientMessageId: true, conversationId: true, senderId: true, body: true, createdAt: true } }
        }
      });
      if (queuedForUnblock) {
        ack?.({ ok: true, message });
        return;
      }
      const restored = await prisma.conversationMember.updateMany({
        where: { conversationId: message.conversationId, deletedAt: { not: null } },
        data: { deletedAt: null }
      });
      if (restored.count) {
        for (const member of members) io.to(`user:${member.userId}`).emit('conversation:restored', { conversationId: message.conversationId });
      }
      ack?.({ ok: true, message });
      io.to(`conversation:${message.conversationId}`).emit('message:new', message);
      for (const member of members) io.to(`user:${member.userId}`).emit('message:new', message);
    } catch (err) {
      console.error('Unable to persist message', err);
      ack?.({ ok: false, error: 'Unable to persist message' });
    }
  });
  socket.on('reaction:toggle', async (payload, ack) => {
    const data = z.object({ messageId: z.string().min(1), emoji: z.enum(REACTION_EMOJIS) }).safeParse(payload);
    if (!data.success) return ack?.({ ok: false, error: 'Invalid reaction' });
    try {
      const message = await prisma.message.findFirst({
        where: { id: data.data.messageId, conversation: { members: { some: { userId: user.id } } } },
        select: { id: true, conversationId: true, createdAt: true, senderId: true, conversation: { select: { type: true } } }
      });
      if (!message) return ack?.({ ok: false, error: 'Message not found' });
      if (message.conversation.type === 'DIRECT') {
        const block = await prisma.userBlock.findFirst({
          where: { OR: [{ blockerId: user.id, blockedId: message.senderId }, { blockerId: message.senderId, blockedId: user.id }] }
        });
        if (block) return ack?.({ ok: false, error: 'Reactions are unavailable while this user is blocked.' });
      }
      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_userId: { conversationId: message.conversationId, userId: user.id } },
        select: { status: true, joinedAt: true, clearedAt: true, deletedAt: true }
      });
      if (!member || member.status !== 'ACCEPTED' || member.deletedAt ||
          (message.conversation.type === 'GROUP' && message.createdAt <= member.joinedAt) ||
          (member.clearedAt && message.createdAt <= member.clearedAt)) return ack?.({ ok: false, error: 'Message not found' });

      const where = { messageId_userId_emoji: { messageId: message.id, userId: user.id, emoji: data.data.emoji } };
      const existing = await prisma.messageReaction.deleteMany({ where: where.messageId_userId_emoji });
      if (!existing.count) {
        try {
          await prisma.messageReaction.create({ data: { messageId: message.id, userId: user.id, emoji: data.data.emoji } });
        } catch (err) {
          if (!(err instanceof Prisma.PrismaClientKnownRequestError) || err.code !== 'P2002') throw err;
        }
      }
      const [reactions, members] = await Promise.all([
        prisma.messageReaction.findMany({ where: { messageId: message.id }, select: { emoji: true, userId: true } }),
        prisma.conversationMember.findMany({ where: { conversationId: message.conversationId, status: 'ACCEPTED' }, select: { userId: true } })
      ]);
      for (const conversationMember of members) {
        io.to(`user:${conversationMember.userId}`).emit('reaction:update', {
          messageId: message.id,
          reactions: summarizeReactions(reactions, conversationMember.userId)
        });
      }
      ack?.({ ok: true });
    } catch (err) {
      console.error('Unable to update message reaction', err);
      ack?.({ ok: false, error: 'Unable to update reaction' });
    }
  });
  socket.on('receipt:delivered', async payload => {
    const data = z.object({ messageId: z.string().min(1) }).safeParse(payload);
    if (!data.success) return;
    try {
      const existingReceipt = await prisma.messageReceipt.findUnique({
        where: { messageId_userId: { messageId: data.data.messageId, userId: user.id } },
        include: { message: { select: { senderId: true, conversation: { select: { type: true } } } } }
      });
      if (!existingReceipt) return;
      if (existingReceipt.message.conversation.type === 'DIRECT') {
        const block = await prisma.userBlock.findUnique({
          where: { blockerId_blockedId: { blockerId: user.id, blockedId: existingReceipt.message.senderId } }
        });
        if (block && !existingReceipt.deliveredAt) return;
      }
      const receipt = await prisma.messageReceipt.update({
        where: { messageId_userId: { messageId: data.data.messageId, userId: user.id }, deliveredAt: null },
        data: { deliveredAt: new Date() },
        include: { message: { select: { senderId: true, conversationId: true } } }
      });
      const update = { messageId: data.data.messageId, conversationId: receipt.message.conversationId, userId: user.id, deliveredAt: receipt.deliveredAt?.toISOString() || null, readAt: receipt.readAt?.toISOString() || null };
      io.to(`user:${receipt.message.senderId}`).emit('receipt:update', update);
      io.to(`user:${user.id}`).emit('receipt:update', update);
    } catch (err) {
      if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2025') return;
      console.error('Unable to update delivery receipt', err);
    }
  });
  socket.on('receipt:read', async payload => {
    const parsed = z.object({ messageIds: z.array(z.string().min(1)).max(100) }).safeParse(payload);
    if (!parsed.success) return;
    try {
      const blocks = await prisma.userBlock.findMany({ where: { blockerId: user.id }, select: { blockedId: true } });
      const blockedSenderIds = blocks.map(block => block.blockedId);
      const messages = await prisma.message.findMany({
        where: {
          id: { in: parsed.data.messageIds },
          senderId: { not: user.id },
          conversation: { members: { some: { userId: user.id, status: 'ACCEPTED', deletedAt: null } } },
          receipts: { some: { userId: user.id, readAt: null } },
          OR: [
            { senderId: { notIn: blockedSenderIds } },
            { receipts: { some: { userId: user.id, deliveredAt: { not: null }, readAt: null } } },
            { conversation: { type: 'GROUP' } }
          ]
        },
        select: { id: true, senderId: true, conversationId: true }
      });
      if (!messages.length) return;
      const readAt = new Date();
      await prisma.messageReceipt.updateMany({
        where: { messageId: { in: messages.map(message => message.id) }, userId: user.id, readAt: null },
        data: { readAt, deliveredAt: readAt }
      });
      const update = { userId: user.id, deliveredAt: readAt.toISOString(), readAt: readAt.toISOString() };
      for (const message of messages) {
        const receiptUpdate = { ...update, messageId: message.id, conversationId: message.conversationId };
        io.to(`user:${message.senderId}`).emit('receipt:update', receiptUpdate);
        io.to(`user:${user.id}`).emit('receipt:update', receiptUpdate);
      }
    } catch (err) {
      console.error('Unable to update read receipts', err);
    }
  });
});
server.listen(Number(process.env.PORT || 4000), () => console.log(`HeyBuddy API listening on ${process.env.PORT || 4000}`));
