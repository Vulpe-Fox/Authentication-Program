import express from 'express';
import * as authCtrl from '../controllers/authController';
import { authenticate, authLimiter } from '../utils/middleware';

const router = express.Router();

router.post('/register', authLimiter, authCtrl.register);
router.post('/login', authLimiter, authCtrl.login);
router.post('/refresh', authCtrl.refresh);
router.post('/logout', authCtrl.logout);

// protected (mfa)
router.post('/mfa/begin', authenticate, authCtrl.beginEnableMfa);
router.post('/mfa/verify-enable', authenticate, authCtrl.verifyEnableMfa);
router.post('/mfa/verify-for-session', authenticate, authCtrl.verifyMfaForSession);

export default router;