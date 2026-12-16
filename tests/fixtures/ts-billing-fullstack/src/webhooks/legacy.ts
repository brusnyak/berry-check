import express from 'express';

const router = express.Router();

// Deliberately unsigned webhook handler
router.post('/legacy-stripe-webhook', (req: any, res: any) => {
  const event = req.body;
  return res.json({ received: event?.type });
});

export default router;
