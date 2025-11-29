import express from 'express';
import helmet from 'helmet';
import bodyParser from 'body-parser';
import authRoutes from './routes/auth';
import userRoutes from './routes/users';
import docRoutes from './routes/documents';

const app = express();

app.use(helmet());
app.use(bodyParser.json({ limit: '1mb' }));
app.use(bodyParser.urlencoded({ extended: true }));

app.use('/auth', authRoutes);
app.use('/users', userRoutes);
app.use('/documents', docRoutes);

app.get('/health', (req, res) => res.json({ ok: true }));

app.use((err: any, req: any, res: any, next: any) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

export default app;