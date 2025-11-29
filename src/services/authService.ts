import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import prisma from '../prisma';
import { v4 as uuidv4 } from 'uuid';
import ms from 'ms';

const JWT_SECRET = process.env.JWT_SECRET!;
const REFRESH_SECRET = process.env.REFRESH_TOKEN_SECRET!;
const ACCESS_EXPIRES: number = Number(process.env.ACCESS_TOKEN_EXPIRES_IN);
const REFRESH_EXPIRES: number = Number(process.env.REFRESH_TOKEN_EXPIRES_IN);
const SALT_ROUNDS = 12;

export async function hashPassword(password: string) {
    return bcrypt.hash(password, SALT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string) {
    return bcrypt.compare(password, hash);
}

export function createAccessToken(userId: number, opts?: { mfaVerified?: boolean }) {
    const payload = {
        sub: userId,
        mfa_verified: !!opts?.mfaVerified
    };
    return jwt.sign(payload, JWT_SECRET, { expiresIn: ACCESS_EXPIRES });
}

export async function createRefreshToken(userId: number) {
    const token = uuidv4() + '.' + uuidv4();
    const expiresAt = new Date(Date.now() + ms(REFRESH_EXPIRES));
    await prisma.refreshToken.create({
        data: {
            token,
            userId,
            expiresAt
        }
    });
    return token;
}

export async function revokeRefreshToken(token: string) {
    await prisma.refreshToken.deleteMany({ where: { token } });
}

export async function validateRefreshToken(token: string) {
    const row = await prisma.refreshToken.findUnique({ where: { token } });
    if (!row) return null;
    if (row.expiresAt < new Date()) {
        // delete expired tokens
        await prisma.refreshToken.deleteMany({ where: { token } });
        return null;
    }
    return row;
}