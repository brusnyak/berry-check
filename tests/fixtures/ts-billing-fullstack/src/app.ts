import express from 'express';
import cors from 'cors';
import { handleStripeWebhook } from './routes/billing.ts';

export const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.post('/api/billing/webhook', express.raw({ type: 'application/json' }), handleStripeWebhook);
app.use(express.json());
