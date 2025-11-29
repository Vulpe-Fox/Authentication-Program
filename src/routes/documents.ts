import express from 'express';
import * as docCtrl from '../controllers/documentController';
import { authenticate } from '../utils/middleware';

const router = express.Router();

router.post('/upload', authenticate, docCtrl.uploadDocumentHandler);
router.get('/', authenticate, docCtrl.listDocuments);
router.get('/:id/download', authenticate, docCtrl.downloadDocument);

export default router;