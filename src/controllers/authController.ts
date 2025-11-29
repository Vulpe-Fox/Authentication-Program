import { Request, Response } from 'express';
import prisma from '../prisma';
import * as authService from '../services/authService';
import speakeasy from 'speakeasy';
import qrcode from 'qrcode';
import { authLimiter } from '../utils/middleware'; // TODO: add limiter

/**
 * POST /auth/register
 * { email, password }
 */
export async function register(req: Request, res: Response) {
    const { email, password } = req.body;
    if(!email || !password){
        return res.status(400).json({ error: 'Email and password required' });
    }

    const existing = await prisma.user.findUnique({ where: { email } });
    if(existing){
        return res.status(400).json({ error: 'Email already registered' });
    }

    const hash = await authService.hashPassword(password);
    const user = await prisma.user.create({ data: { email, passwordHash: hash } });
    return res.status(201).json({ id: user.id, email: user.email });
}

/**
 * POST /auth/login
 * { email, password }
 */
export async function login(req: Request, res: Response) {
    const { email, password } = req.body;
    if(!email || !password){
        return res.status(400).json({ error: 'email and password required' });
    }

    const user = await prisma.user.findUnique({ where: { email } });
    if(!user){
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    const ok = await authService.verifyPassword(password, user.passwordHash);
    if(!ok){
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    const access = authService.createAccessToken(user.id, { mfaVerified: !user.mfaEnabled });
    const refresh = await authService.createRefreshToken(user.id);
    return res.json({ access, refresh, mfaRequired: user.mfaEnabled });
}

/**
 * POST /auth/refresh
 * { refreshToken }
 */
export async function refresh(req: Request, res: Response) {
    const { refreshToken } = req.body;
    if(!refreshToken){ 
        return res.status(400).json({ error: 'refreshToken required' });
    }

    const row = await authService.validateRefreshToken(refreshToken);
    if(!row){
        return res.status(401).json({ error: 'Invalid refresh token' });
    }

    const user = await prisma.user.findUnique({ where: { id: row.userId } });
    if(!user){
        return res.status(401).json({ error: 'Invalid user' });
    }

    const access = authService.createAccessToken(user.id, { mfaVerified: !user.mfaEnabled });
    return res.json({ access });
}

/**
 * POST /auth/logout
 * { refreshToken? }
 */
export async function logout(req: Request, res: Response) {
    const { refreshToken } = req.body;
    if (refreshToken) await authService.revokeRefreshToken(refreshToken);
    return res.json({ ok: true });
}

/**
 * POST /auth/mfa/begin
 * Auth required (user logged in). Creates temporary secret + returns QR data URL
 */
export async function beginEnableMfa(req: Request, res: Response) {
    const user = req.user;
    const secret = speakeasy.generateSecret({ length: 20, name: `ConfidentialService:${user.email}` });
    await prisma.user.update({ where: { id: user.id }, data: { mfaTempSecret: secret.base32 } });
    if(secret.otpauth_url === undefined) {
        return res.status(401).json({ error: 'No MFA service.' });
    }
    const qrDataUrl = await qrcode.toDataURL(secret.otpauth_url);
    return res.json({ qrDataUrl, base32: secret.base32 });
}

/**
 * POST /auth/mfa/verify-enable
 * { token } - verify token from authenticator to commit MFA secret
 */
export async function verifyEnableMfa(req: Request, res: Response) {
    const user = req.user;
    const { token } = req.body;
    if(!token){
        return res.status(400).json({ error: 'token required' });
    }

    const dbUser = await prisma.user.findUnique({ where: { id: user.id } });
    if(!dbUser?.mfaTempSecret){
        return res.status(400).json({ error: 'No MFA setup in progress' });
    }

    const verified = speakeasy.totp.verify({ secret: dbUser.mfaTempSecret!, encoding: 'base32', token, window: 1 });
    if(!verified){
        return res.status(400).json({ error: 'Invalid token' });
    }
    await prisma.user.update({
        where: { id: user.id },
        data: { 
            mfaSecret: dbUser.mfaTempSecret, 
            mfaTempSecret: null, 
            mfaEnabled: true 
        }
    });
    return res.json({ ok: true });
}

/**
 * POST /auth/mfa/verify-for-session
 * { token } - require auth; issues a new access token with mfa_verified true
 */
export async function verifyMfaForSession(req: Request, res: Response) {
    const user = req.user;
    const { token } = req.body;
    if(!token){
        return res.status(400).json({ error: 'token required' });
    }

    const dbUser = await prisma.user.findUnique({ where: { id: user.id } });
    if(!dbUser?.mfaEnabled || !dbUser.mfaSecret){
        return res.status(400).json({ error: 'MFA not enabled' });
    }

    const verified = speakeasy.totp.verify({ secret: dbUser.mfaSecret, encoding: 'base32', token, window: 1 });
    if (!verified){
        return res.status(401).json({ error: 'Invalid MFA token' });
    }

    const access = authService.createAccessToken(dbUser.id, { mfaVerified: true });
    return res.json({ access });
}