// src/routes/users.ts
import express from 'express';
import * as userCtrl from '../controllers/userController';
import { authenticate } from '../utils/middleware';

const router = express.Router();
router.use(authenticate);

router.get('/confidential/fields', userCtrl.listFieldTypes);
router.get('/confidential', userCtrl.getUserConfidentials);
router.post('/confidential', userCtrl.upsertUserConfidential);
router.post('/confidential/set-updatable', userCtrl.setFieldUpdatable);

export default router;