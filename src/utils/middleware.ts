import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import prisma from '../prisma';
import rateLimit from 'express-rate-limit';

const JWT_SECRET: string = process.env.JWT_SECRET as string;

if(!JWT_SECRET){
    throw new Error('JWT_SECRET must be set in environment.');
}

export interface AuthPayload {
    sub: number;
    mfa_verified?: boolean; // not really needed with mandatory MFA, but adapting previous solution
    iat?: number;
    exp?: number;
}

declare global {
    namespace Express {
        interface Request {
            user?: any;
            authPayload?: AuthPayload;
        }
    }
}

export async function authenticate(req: Request, res: Response, next: NextFunction) {
    const auth = req.headers.authorization;
    if(!auth || !auth.startsWith('Bearer ')){
        return res.status(401).json({ error: 'Missing bearer token' });
    }

    const token = auth.slice(7);

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        if (typeof decoded !== "object" || !("sub" in decoded) || decoded.sub == null) {
            return res.status(401).json({ error: "Invalid payload" });
        }

        const subNumber = Number(decoded.sub);
        if (Number.isNaN(subNumber)) {
            return res.status(401).json({ error: "Token is not a valid number" });
        }

        const payload: AuthPayload = {
            sub: subNumber,
            mfa_verified: (decoded as any).mfa_verified,
            iat: decoded.iat,
            exp: decoded.exp,
        };

        const user = await prisma.user.findUnique({ where: { id: payload.sub } });

        if(!user){
            return res.status(401).json({ error: 'Invalid token user' });
        }
        req.user = user;
        req.authPayload = payload;
        next();
    } catch(err) {
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

// this should always return next()
export function requireMfaVerified(req: Request, res: Response, next: NextFunction) {
    if (req.authPayload?.mfa_verified) return next();
    return res.status(403).json({ error: 'MFA verified token required' });
}

// limiter for attempts per minute
export const authLimiter = rateLimit({
    windowMs: 300_000,
    max: 8,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please try again later.' }
});