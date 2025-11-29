import { Request, Response } from 'express';
import multer from 'multer';
import * as docService from '../services/documentService';
import prisma from '../prisma';
import { requireMfaVerified } from '../utils/middleware'; // TODO: Add middleware

// multer memory storage
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024 } });

/** POST /documents/upload (auth required) */
export async function uploadDocumentHandler(req: Request, res: Response) {
    upload.single('file')(req as any, res as any, async (err) => {
        if(err){
            return res.status(400).json({ error: err.message });
        }

        const file = (req as any).file as Express.Multer.File | undefined;
        if(!file){
            return res.status(400).json({ error: 'No file uploaded under "file" field' });
        }

        try {
            const doc = await docService.storeFileAndRecord({
                buffer: file.buffer,
                originalName: file.originalname,
                mimeType: file.mimetype,
                size: file.size,
                userId: req.user.id
            });
            return res.status(201).json({ id: doc.id, filename: doc.filename, createdAt: doc.createdAt });
        } catch (e) {
            console.error(e);
            return res.status(500).json({ error: 'Upload failed' });
        }
    });
}

/** GET /documents (auth required) */
export async function listDocuments(req: Request, res: Response) {
    const docs = await prisma.document.findMany({
        where: { userId: req.user.id },
        select: { 
            id: true, 
            filename: true, 
            mimeType: true, 
            sizeBytes: true, 
            createdAt: true, 
            requiresMfa: true 
        }
    });
    return res.json(docs);
}

/** GET /documents/:id/download
 *  Authentication required. If document.requiresMfa is true, the access token must have mfa_verified:true.
 */
export async function downloadDocument(req: Request, res: Response) {
    const id = Number(req.params.id);
    if(Number.isNaN(id)){
        return res.status(400).json({ error: 'Invalid id' });
    }

    const docRow = await prisma.document.findUnique({ where: { id } });
    if(!docRow){
        return res.status(404).json({ error: 'Document not found' });
    }

    if(docRow.userId !== req.user.id){
        return res.status(403).json({ error: 'Not permitted' });
    }
    if (docRow.requiresMfa) {
        if(!req.authPayload?.mfa_verified){
            return res.status(403).json({ error: 'MFA vis required to download this document' });
        }
    }

    try {
        const file = await docService.getAndDecryptDocument(id, req.user.id);
        res.setHeader('Content-Disposition', `attachment; filename="${file.filename}"`);
        if(file.mimeType){
            res.setHeader('Content-Type', file.mimeType);
        }
        return res.send(file.buffer);
    } catch (e) {
        console.error(e);
        return res.status(500).json({ error: 'Failed to retrieve document' });
    }
}