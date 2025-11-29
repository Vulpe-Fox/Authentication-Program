import crypto from 'crypto';

// encryption is done using aes-256-gcm, but can be adapted to more secure standards
// will require minor migration in a real app
const MASTER_KEY = process.env.MASTER_ENC_KEY;

if(!MASTER_KEY) {
    console.error("Please set MASTER_ENC_KEY in environment.");
}

function decodeMasterKey(): Buffer {
    if(!MASTER_KEY){
        throw new Error('MASTER_ENC_KEY not configured');
    }
    // hex key
    if (/^[0-9a-fA-F]{64}$/.test(MASTER_KEY)) {
        return Buffer.from(MASTER_KEY, 'hex');
    }
    // alternate b64 key
    return Buffer.from(MASTER_KEY, 'base64');
}

const KEY = MASTER_KEY ? decodeMasterKey() : null;

if(KEY && KEY.length !== 32) {
    throw new Error('MASTER_ENC_KEY decoded length must be 256 bits');
}

type EncryptedPayload = {
    iv: string;      
    authTag: string; 
    data: string;    
};

export function encryptBufferToPayload(buffer: Buffer): EncryptedPayload {
    if (!KEY){
        throw new Error('Encryption key not configured');
    } 
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
    const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
        iv: iv.toString('base64'),
        authTag: authTag.toString('base64'),
        data: encrypted.toString('base64'),
    };
}

export function decryptPayloadToBuffer(payload: EncryptedPayload): Buffer {
    if(!KEY){ 
        throw new Error('Encryption key not configured');
    }
    const iv = Buffer.from(payload.iv, 'base64');
    const authTag = Buffer.from(payload.authTag, 'base64');
    const data = Buffer.from(payload.data, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
    return decrypted;
}

// Helpers for text values (small confidential fields)
export function encryptText(plaintext: string): string {
    const payload = encryptBufferToPayload(Buffer.from(plaintext, 'utf8'));
    return JSON.stringify(payload);
}

export function decryptText(payloadJson: string): string {
    const payload: EncryptedPayload = JSON.parse(payloadJson);
    const buf = decryptPayloadToBuffer(payload);
    return buf.toString('utf8');
}