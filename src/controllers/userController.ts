import { Request, Response } from 'express';
import prisma from '../prisma';
import { encryptText, decryptText } from '../utils/encryptionUtil';

/** GET /users/confidential/fields */
export async function listFieldTypes(req: Request, res: Response) {
    const rows = await prisma.confidentialField.findMany({ select: { fieldKey: true, description: true } });
    return res.json(rows);
}

/** GET /users/confidential */
export async function getUserConfidentials(req: Request, res: Response) {
    const user = req.user;
    const rows = await prisma.userConfidential.findMany({ where: { userId: user.id } });
    const result = rows.map(r => ({
        fieldKey: r.fieldKey,
        value: decryptText(r.encryptedValue),
        updatable: r.updatable,
        createdAt: r.createdAt
    }));
    return res.json(result);
}

/** POST /users/confidential  { fieldKey, value } */
export async function upsertUserConfidential(req: Request, res: Response) {
    const user = req.user;
    const { fieldKey, value } = req.body;
    if(!fieldKey || typeof value === 'undefined'){
        return res.status(400).json({ error: 'fieldKey and value required' });
    }

    const cf = await prisma.confidentialField.findUnique({ where: { fieldKey } });
    if(!cf){
        return res.status(400).json({ error: 'Unknown confidential field' });
    }

    const existing = await prisma.userConfidential.findUnique({ where: { userId_fieldKey: { userId: user.id, fieldKey } } });
    const encryptedValue = encryptText(String(value));

    if(existing){
        if (!existing.updatable) return res.status(403).json({ error: 'This field is blocked from updates' });
        await prisma.userConfidential.update({ where: { id: existing.id }, data: { encryptedValue } });
        return res.json({ ok: true });
    }else{
        await prisma.userConfidential.create({ data: { userId: user.id, fieldKey, encryptedValue, updatable: true } });
        return res.json({ ok: true });
    }
}

/** POST /users/confidential/set-updatable  { fieldKey, updatable } */
export async function setFieldUpdatable(req: Request, res: Response) {
    const user = req.user;
    const { fieldKey, updatable } = req.body;
    if(typeof updatable !== 'boolean'){
        return res.status(400).json({ error: 'updatable must be boolean' });
    }

    const existing = await prisma.userConfidential.findUnique({ where: { userId_fieldKey: { userId: user.id, fieldKey } } });
    if(!existing){
        return res.status(404).json({ error: 'No confidential entry found' });
    }
    
    await prisma.userConfidential.update({ where: { id: existing.id }, data: { updatable } });
    return res.json({ ok: true });
}