import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function handleStripeWebhook(rawBody: Buffer, sig: string, db: any) {
  const event = stripe.webhooks.constructEvent(
    rawBody,
    sig,
    process.env.STRIPE_WEBHOOK_SECRET!
  );

  const inserted = await db.query(
    'INSERT INTO processed_stripe_events (event_id) VALUES ($1) ON CONFLICT (event_id) DO NOTHING RETURNING event_id',
    [event.id]
  );
  if (!inserted.rows.length) return { duplicate: true };

  switch (event.type) {
    case 'checkout.session.completed':
      break;
    case 'customer.subscription.deleted':
    case 'invoice.payment_failed':
      break;
  }
  return { ok: true };
}
