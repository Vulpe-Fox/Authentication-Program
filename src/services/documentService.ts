import { promises as fs } from 'fs';
import path from 'path';
import prisma from '../prisma';
import { encryptBufferToPayload, decryptPayloadToBuffer } from '../utils/encryptionUtil';
import { v4 as uuidv4 } from 'uuid';

const UPLOAD_DIR = process.env.UPLOAD_DIR ?? './uploads';

async function ensureUploadDir() {
    await fs.mkdir(UPLOAD_DIR, { recursive: true });
}

export async function storeFileAndRecord(params: {
    buffer: Buffer;
    originalName: string;
    mimeType?: string;
    size?: number;
    userId: number;
}) {
    await ensureUploadDir();
    const { buffer, originalName, mimeType, size, userId } = params;
    const payload = encryptBufferToPayload(buffer);
    const storageFilename = `${uuidv4()}.enc.json`;
    const storagePath = path.join(UPLOAD_DIR, storageFilename);
    await fs.writeFile(storagePath, JSON.stringify(payload), 'utf8');
    const doc = await prisma.document.create({
        data: {
        userId,
        filename: originalName,
        storageFilename,
        mimeType,
        sizeBytes: size ? size : undefined,
        requiresMfa: true
        }
    });
    return doc;
}

export async function getAndDecryptDocument(docId: number, userId: number) {
    const doc = await prisma.document.findFirst({ where: { id: docId, userId } });
    if(!doc){
        throw new Error('Document not found');
    }

    const storagePath = path.join(UPLOAD_DIR, doc.storageFilename);
    const content = await fs.readFile(storagePath, 'utf8');
    const payload = JSON.parse(content);
    const buf = decryptPayloadToBuffer(payload);
    return { 
        buffer: buf, 
        filename: doc.filename, 
        mimeType: doc.mimeType 
    };
}