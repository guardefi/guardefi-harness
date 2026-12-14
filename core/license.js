// GuardeFi license keys: `GDF1.<payload>.<signature>`, both base64url. The payload is JSON,
// the signature is Ed25519 over `GDF1.<payload>`. The desktop app verifies offline with the
// public key below; only the license service (netlify/functions) holds the private key.
const { createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');

const PREFIX = 'GDF1';
const PUBLIC_KEY = 'MCowBQYDK2VwAyEAZ+ubeUZdygL9smLPe2EwiCZ7gnH+v9rCC1oFa7YeL+A=';
const PLANS = { pro: 1, team: 2, enterprise: 3 };
const TEAM_SEATS = 5;
const GRACE_MS = 7 * 24 * 3600 * 1000;
// Stripe price lookup keys this service may license. The Stripe account sells other products too.
const PRICES = {
  guardefi_pro_monthly: 'pro', guardefi_pro_annual: 'pro',
  guardefi_team_monthly: 'team', guardefi_team_annual: 'team',
};

const b64 = (buffer) => Buffer.from(buffer).toString('base64url');
const publicKey = (der = PUBLIC_KEY) => createPublicKey({ key: Buffer.from(der, 'base64'), format: 'der', type: 'spki' });
const privateKey = (der) => createPrivateKey({ key: Buffer.from(der, 'base64'), format: 'der', type: 'pkcs8' });

function signLicense(payload, privateKeyDer) {
  const body = `${PREFIX}.${b64(JSON.stringify({ v: 1, ...payload }))}`;
  return `${body}.${b64(sign(null, Buffer.from(body), privateKey(privateKeyDer)))}`;
}

// Returns the verified payload, or throws. Expiry is not an error here; see licenseStatus.
function readLicense(token, publicKeyDer = PUBLIC_KEY) {
  const parts = typeof token === 'string' ? token.trim().split('.') : [];
  if (parts.length !== 3 || parts[0] !== PREFIX || token.length > 4096) throw new Error('This is not a GuardeFi license key.');
  const body = `${parts[0]}.${parts[1]}`;
  if (!verify(null, Buffer.from(body), publicKey(publicKeyDer), Buffer.from(parts[2], 'base64url'))) {
    throw new Error('This license key failed its signature check.');
  }
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { payload = null; }
  if (payload?.v !== 1 || !PLANS[payload.plan] || !Number.isInteger(payload.seats) || payload.seats < 1 ||
      typeof payload.email !== 'string' || typeof payload.subscription !== 'string' || !Number.isFinite(Date.parse(payload.expiresAt)) ||
      (payload.org !== undefined && typeof payload.org !== 'string')) {
    throw new Error('This license key is malformed.');
  }
  return payload;
}

function licenseStatus(token, { now = Date.now(), publicKeyDer } = {}) {
  const payload = readLicense(token, publicKeyDer);
  return { ...payload, active: now < Date.parse(payload.expiresAt) };
}

// The SPKI public key for a private key, so the license service verifies with the key it signs with.
const publicKeyFor = (privateKeyDer) => createPublicKey(privateKey(privateKeyDer)).export({ format: 'der', type: 'spki' }).toString('base64');

const allows = (status, plan) => Boolean(status?.active && PLANS[status.plan] >= PLANS[plan]);

// Builds the license payload from a Stripe subscription expanded with items.data.price.
function payloadFromSubscription(subscription, email) {
  if (!['active', 'trialing', 'past_due'].includes(subscription?.status)) throw new Error('This subscription is not active.');
  const item = subscription.items?.data?.find(({ price }) => PRICES[price?.lookup_key]);
  if (!item) throw new Error('This subscription is not a GuardeFi plan.');
  const plan = PRICES[item.price.lookup_key];
  const periodEnd = item.current_period_end ?? subscription.current_period_end;
  if (!Number.isInteger(periodEnd)) throw new Error('This subscription has no billing period.');
  return {
    plan, seats: plan === 'team' ? TEAM_SEATS * item.quantity : item.quantity,
    email, customer: typeof subscription.customer === 'string' ? subscription.customer : subscription.customer?.id,
    subscription: subscription.id, livemode: subscription.livemode, status: subscription.status,
    issuedAt: new Date().toISOString(), expiresAt: new Date(periodEnd * 1000 + GRACE_MS).toISOString(),
  };
}

module.exports = { signLicense, readLicense, publicKeyFor, licenseStatus, allows, payloadFromSubscription, PRICES, TEAM_SEATS };
