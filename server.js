import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import crypto from 'crypto';
import dotenv from 'dotenv';
import { User, Transaction } from './models/LedgerModels.js';

dotenv.config();

const app = express();

const defaultAllowedOrigins = [
  'http://localhost:5173',
  'http://127.0.0.1:5173',
  'http://localhost:5174',
  'http://127.0.0.1:5174',
  'https://localhost',
  'http://localhost',
  'capacitor://localhost',
  'ionic://localhost'
];

const extraOrigins = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const allowedOrigins = [...new Set([...defaultAllowedOrigins, ...extraOrigins])];

const corsOptions = {
  origin(origin, callback) {
    // Allow non-browser requests (curl/Render health) or allowlisted origins + Vercel deployments
    if (
      !origin ||
      allowedOrigins.includes(origin) ||
      /^https:\/\/[a-z0-9-]+\.vercel\.app$/i.test(origin)
    ) {
      return callback(null, true);
    }
    return callback(new Error(`Origin ${origin} not allowed by CORS`));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-creator-key']
};

app.use(cors(corsOptions));
app.options(/.*/, cors(corsOptions));
app.use(express.json({ limit: '5mb' }));
app.use((req, _res, next) => {
  if (req.body === undefined || req.body === null) {
    req.body = {};
  }
  next();
});

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/inkledger_pro';
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');

if (!process.env.AUTH_SECRET) {
  console.warn('Warning: AUTH_SECRET is not set in backend/.env; sessions will reset on restart');
}
if (!process.env.CREATOR_INBOX_KEY) {
  console.warn('Warning: CREATOR_INBOX_KEY is not set in backend/.env');
}

let dbConnectionPromise = null;
async function ensureDbConnected() {
  if (mongoose.connection.readyState === 1) return;
  if (!dbConnectionPromise) {
    dbConnectionPromise = mongoose.connect(MONGO_URI).catch((err) => {
      dbConnectionPromise = null;
      throw err;
    });
  }
  await dbConnectionPromise;
}

app.use(async (_req, res, next) => {
  try {
    await ensureDbConnected();
    next();
  } catch (err) {
    console.error('Database connection error:', err);
    res.status(503).json({ error: 'Database temporarily unavailable. Please try again shortly.' });
  }
});

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || !storedHash || !storedHash.includes(':')) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, originalHex] = parts;
  if (!salt || !originalHex || !/^[0-9a-f]+$/i.test(originalHex)) return false;
  try {
    const candidateBuf = crypto.scryptSync(password, salt, 64);
    const originalBuf = Buffer.from(originalHex, 'hex');
    if (candidateBuf.length !== originalBuf.length) return false;
    return crypto.timingSafeEqual(candidateBuf, originalBuf);
  } catch {
    return false;
  }
}

function signAuthToken(userId) {
  const payload = Buffer.from(
    JSON.stringify({
      sub: String(userId),
      exp: Date.now() + 1000 * 60 * 60 * 24 * 7
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;
  try {
    const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (typeof parsed?.sub !== 'string' || !parsed.exp || Date.now() > parsed.exp) return null;
    return parsed.sub;
  } catch {
    return null;
  }
}

function normalizeEntitlements(raw) {
  return {
    smsAutoSync: Boolean(raw?.smsAutoSync),
    customThemes: Boolean(raw?.customThemes),
    premiumVault: Boolean(raw?.premiumVault)
  };
}

function normalizeSettings(rawSettings) {
  const s = rawSettings?.toObject ? rawSettings.toObject() : { ...(rawSettings || {}) };
  if (s.theme === 'blueprint') {
    s.theme = 'orange';
  }
  s.customTheme = {
    bg: s.customTheme?.bg || '#F5F0FF',
    card: s.customTheme?.card || '#FFFFFF',
    ink: s.customTheme?.ink || '#1E1B4B',
    obsidian: s.customTheme?.obsidian || '#312E81',
    lime: s.customTheme?.lime || '#F472B6'
  };
  return s;
}

function serializeUser(user, extra = {}) {
  return {
    _id: user._id,
    name: user.name,
    aliasName: user.aliasName,
    avatarUrl: user.avatarUrl,
    accountTier: user.accountTier || 'free',
    entitlements: normalizeEntitlements(user.entitlements),
    ...extra
  };
}

async function computeUserLedger(userId, initialBalance) {
  const activeTransactions = await Transaction.find({
    userId,
    isDeleted: false
  }).sort({ date: -1 });
  const trashedTransactions = await Transaction.find({
    userId,
    isDeleted: true
  }).sort({ deletedAt: -1 });

  const totalIncome = activeTransactions
    .filter((t) => t.type === 'income')
    .reduce((acc, t) => acc + Number(t.amount || 0), 0);
  const totalSpend = activeTransactions
    .filter((t) => t.type === 'expense')
    .reduce((acc, t) => acc + Number(t.amount || 0), 0);

  const availableBalance = Number(initialBalance || 0) + totalIncome - totalSpend;

  return {
    activeTransactions,
    trashedTransactions,
    totalIncome,
    totalSpend,
    availableBalance
  };
}

async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
    const userId = verifyAuthToken(token);
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized: please sign in to FinTrack' });
    }
    const user = await User.findById(userId);
    if (!user) {
      return res.status(401).json({ error: 'Account no longer exists' });
    }
    req.user = user;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid session token' });
  }
}

function requireCreatorKey(req, res, next) {
  const key = req.headers['x-creator-key'];
  const expected = process.env.CREATOR_INBOX_KEY;
  if (!expected || typeof key !== 'string' || !key) {
    return res.status(403).json({ error: 'Invalid Creator / Admin Secret Key' });
  }
  const keyHash = crypto.createHash('sha256').update(key).digest();
  const expHash = crypto.createHash('sha256').update(expected).digest();
  if (!crypto.timingSafeEqual(keyHash, expHash)) {
    return res.status(403).json({ error: 'Invalid Creator / Admin Secret Key' });
  }
  next();
}

function isSafeAvatarUrl(url) {
  if (typeof url !== 'string') return false;
  const trimmed = url.trim();
  return (
    trimmed.startsWith('https://') ||
    trimmed.startsWith('http://') ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('data:image/')
  );
}

const SupportNoteSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    supporterName: { type: String, default: 'Anonymous Supporter', trim: true },
    amount: { type: Number, required: true, min: 1 },
    currency: { type: String, default: 'INR' },
    paymentMethod: { type: String, default: 'UPI' },
    upiId: { type: String, required: true, trim: true },
    utrReference: { type: String, required: true, trim: true },
    message: { type: String, default: '', trim: true },
    status: { type: String, enum: ['recorded'], default: 'recorded' }
  },
  { timestamps: true }
);

const SupportNote =
  mongoose.models.SupportNote || mongoose.model('SupportNote', SupportNoteSchema);

const ContactMessageSchema = new mongoose.Schema(
  {
    senderUserId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    senderName: { type: String, default: 'Anonymous User', trim: true },
    topic: {
      type: String,
      enum: ['Feedback', 'Bug Report', 'Feature Request', 'General'],
      default: 'Feedback'
    },
    message: { type: String, required: true, trim: true, maxlength: 1000 },
    isRead: { type: Boolean, default: false },
    adminReply: { type: String, default: '', trim: true, maxlength: 1000 },
    repliedAt: { type: Date, default: null }
  },
  { timestamps: true }
);

const ContactMessage =
  mongoose.models.ContactMessage || mongoose.model('ContactMessage', ContactMessageSchema);

const NewsBannerSchema = new mongoose.Schema(
  {
    badge: { type: String, default: 'UPDATE', trim: true },
    message: { type: String, required: true, trim: true, maxlength: 220 },
    actionPage: {
      type: String,
      enum: ['', 'home', 'transactions', 'add', 'profile', 'settings', 'creator'],
      default: ''
    },
    actionLabel: { type: String, default: '', trim: true },
    isActive: { type: Boolean, default: true }
  },
  { timestamps: true }
);

const NewsBanner =
  mongoose.models.NewsBanner || mongoose.model('NewsBanner', NewsBannerSchema);

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'fintrack-backend' });
});

const authAttempts = new Map();
function authRateLimit(req, res, next) {
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const maxAttempts = 25;
  const ip = req.ip || req.headers['x-forwarded-for'] || 'unknown';
  const entry = authAttempts.get(ip);

  if (!entry || now > entry.resetAt) {
    authAttempts.set(ip, { count: 1, resetAt: now + windowMs });
    if (authAttempts.size > 1000) {
      for (const [k, v] of authAttempts) {
        if (now > v.resetAt) authAttempts.delete(k);
      }
    }
    return next();
  }

  entry.count += 1;
  if (entry.count > maxAttempts) {
    return res.status(429).json({
      error: 'Too many authentication attempts. Please wait a few minutes and try again.'
    });
  }
  return next();
}

// Auth Endpoints
app.post('/api/auth/register', authRateLimit, async (req, res) => {
  try {
    const { name, aliasName, password } = req.body;
    if (!name?.trim() || !aliasName?.trim() || !password || password.length < 6) {
      return res
        .status(400)
        .json({ error: 'Name, alias, and a password (min 6 chars) are required' });
    }
    const cleanAlias = aliasName.trim().toLowerCase();
    const exists = await User.findOne({ aliasName: cleanAlias });
    if (exists) {
      return res.status(409).json({ error: 'An account with that alias already exists' });
    }

    const nextCycle = new Date();
    nextCycle.setDate(nextCycle.getDate() + 30);

    const user = await User.create({
      name: name.trim(),
      aliasName: cleanAlias,
      passwordHash: hashPassword(password),
      accountTier: 'free',
      entitlements: {
        smsAutoSync: false,
        customThemes: false,
        premiumVault: false
      },
      cycleEndDate: nextCycle,
      initialBalance: 0,
      monthlyBudget: 0,
      banks: []
    });

    const token = signAuthToken(user._id);
    res.status(201).json({
      token,
      user: serializeUser(user, { availableBalance: 0 })
    });
  } catch (err) {
    if (err?.code === 11000) {
      return res.status(409).json({ error: 'An account with that alias already exists' });
    }
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/login', authRateLimit, async (req, res) => {
  try {
    const { aliasName, password } = req.body;
    if (!aliasName?.trim() || !password) {
      return res.status(400).json({ error: 'Alias and password are required' });
    }
    const cleanAlias = aliasName.trim().toLowerCase();
    const user = await User.findOne({ aliasName: cleanAlias });
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Invalid alias or password' });
    }

    const token = signAuthToken(user._id);
    res.json({
      token,
      user: serializeUser(user)
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Live Entitlements Endpoint (refreshes SMS Auto Sync / feature access from DB)
app.get('/api/me/entitlements', requireAuth, async (req, res) => {
  try {
    const entitlements = normalizeEntitlements(req.user.entitlements);
    res.json({
      ok: true,
      accountTier: req.user.accountTier || 'free',
      entitlements
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Bootstrap State
app.get('/api/bootstrap', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const {
      activeTransactions,
      trashedTransactions,
      totalIncome,
      totalSpend,
      availableBalance
    } = await computeUserLedger(user._id, user.initialBalance);

    res.json({
      user: serializeUser(user, {
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance,
        banks: user.banks,
        settings: normalizeSettings(user.settings)
      }),
      summary: { availableBalance, totalSpend, totalIncome },
      transactions: activeTransactions,
      trash: trashedTransactions
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Transactions, SMS Sync & Trash
app.post('/api/transactions', requireAuth, async (req, res) => {
  try {
    const { amount, type, reason, category, note, bankId, date, source, smsRef } = req.body;
    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      return res.status(400).json({ error: 'Amount must be a finite number greater than 0' });
    }
    if (type !== 'expense' && type !== 'income') {
      return res.status(400).json({ error: 'Transaction type must be expense or income' });
    }
    if (typeof reason !== 'string' || !reason.trim()) {
      return res.status(400).json({ error: 'Reason is required' });
    }
    if (bankId && !mongoose.isValidObjectId(bankId)) {
      return res.status(400).json({ error: 'Invalid bankId' });
    }
    const parsedDate = date ? new Date(date) : new Date();
    if (Number.isNaN(parsedDate.getTime())) {
      return res.status(400).json({ error: 'Invalid transaction date' });
    }

    const tx = await Transaction.create({
      userId: req.user._id,
      amount: numericAmount,
      type,
      reason: reason.trim(),
      category: typeof category === 'string' && category.trim() ? category.trim() : 'General',
      note: typeof note === 'string' ? note.trim() : '',
      bankId: bankId || null,
      date: parsedDate,
      source: source === 'sms' ? 'sms' : 'manual',
      smsRef: typeof smsRef === 'string' && smsRef.trim() ? smsRef.trim() : null
    });
    res.status(201).json(tx);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/transactions/sms-sync', requireAuth, async (req, res) => {
  try {
    const entitlements = normalizeEntitlements(req.user.entitlements);
    if (!entitlements.smsAutoSync) {
      return res.status(403).json({
        error: 'SMS Auto Detect is a restricted feature. Ask the admin to enable access.'
      });
    }

    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    if (items.length === 0) {
      return res.json({ added: [], skipped: 0 });
    }

    const refs = items
      .map((i) => (typeof i?.smsRef === 'string' ? i.smsRef.trim() : ''))
      .filter(Boolean);
    const existing = await Transaction.find({
      userId: req.user._id,
      smsRef: { $in: refs }
    }).select('smsRef');
    const seenRefs = new Set(existing.map((e) => e.smsRef));

    const docsToInsert = [];
    for (const item of items) {
      const numericAmount = Number(item?.amount);
      const ref = typeof item?.smsRef === 'string' ? item.smsRef.trim() : '';
      if (!Number.isFinite(numericAmount) || numericAmount <= 0 || !ref || seenRefs.has(ref)) {
        continue;
      }
      seenRefs.add(ref);
      const parsedDate = item?.date ? new Date(item.date) : new Date();
      docsToInsert.push({
        userId: req.user._id,
        amount: numericAmount,
        type: item.type === 'income' ? 'income' : 'expense',
        reason: String(item.title || item.reason || 'SMS Transaction').trim(),
        category: typeof item.category === 'string' && item.category.trim() ? item.category.trim() : 'UPI / Bank',
        note: typeof item.note === 'string' && item.note.trim() ? item.note.trim() : 'Auto-synced via SMS',
        date: Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate,
        source: 'sms',
        smsRef: ref
      });
    }

    const added = docsToInsert.length > 0 ? await Transaction.insertMany(docsToInsert) : [];
    res.status(201).json({
      added,
      skipped: items.length - added.length
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/transactions/:id/trash', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid transaction ID' });
    }
    const tx = await Transaction.findOneAndUpdate(
      { _id: req.params.id, userId: req.user._id },
      { isDeleted: true, deletedAt: new Date() },
      { new: true }
    );
    if (!tx) return res.status(404).json({ error: 'Transaction not found' });
    res.json(tx);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/transactions/:id/restore', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid transaction ID' });
    }
    const tx = await Transaction.findOneAndUpdate(
      { _id: req.params.id, userId: req.user._id },
      { isDeleted: false, deletedAt: null },
      { new: true }
    );
    if (!tx) return res.status(404).json({ error: 'Transaction not found' });
    res.json(tx);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/transactions/:id', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid transaction ID' });
    }
    const deleted = await Transaction.findOneAndDelete({
      _id: req.params.id,
      userId: req.user._id
    });
    if (!deleted) return res.status(404).json({ error: 'Transaction not found' });
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Profile & Banks
app.get('/api/profile', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const { availableBalance, totalIncome, totalSpend } = await computeUserLedger(
      user._id,
      user.initialBalance
    );
    res.json({
      user: serializeUser(user, {
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance,
        banks: user.banks,
        settings: normalizeSettings(user.settings)
      }),
      summary: { availableBalance, totalSpend, totalIncome }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/profile', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const {
      name,
      aliasName,
      password,
      avatarUrl,
      cycleEndDate,
      monthlyBudget,
      availableBalance
    } = req.body;

    if (typeof name === 'string') {
      if (!name.trim()) {
        return res.status(400).json({ error: 'Full name cannot be empty' });
      }
      user.name = name.trim();
    }

    if (typeof aliasName === 'string') {
      const cleanAlias = aliasName.trim().toLowerCase();
      if (!cleanAlias) {
        return res.status(400).json({ error: 'Alias cannot be empty' });
      }
      if (cleanAlias !== user.aliasName) {
        const taken = await User.findOne({ aliasName: cleanAlias, _id: { $ne: user._id } });
        if (taken) {
          return res.status(409).json({ error: 'Alias already in use' });
        }
        user.aliasName = cleanAlias;
      }
    }

    if (typeof avatarUrl === 'string' && avatarUrl.trim()) {
      if (!isSafeAvatarUrl(avatarUrl)) {
        return res.status(400).json({ error: 'Invalid avatar URL format' });
      }
      user.avatarUrl = avatarUrl.trim();
    }

    if (cycleEndDate !== undefined && cycleEndDate !== null && cycleEndDate !== '') {
      const parsedCycle = new Date(cycleEndDate);
      if (Number.isNaN(parsedCycle.getTime())) {
        return res.status(400).json({ error: 'Invalid cycle end date' });
      }
      user.cycleEndDate = parsedCycle;
    }

    if (monthlyBudget !== undefined && monthlyBudget !== null && monthlyBudget !== '') {
      const numericBudget = Number(monthlyBudget);
      if (!Number.isFinite(numericBudget) || numericBudget < 0) {
        return res.status(400).json({ error: 'Monthly budget must be a non-negative number' });
      }
      user.monthlyBudget = numericBudget;
    }

    if (
      availableBalance !== undefined &&
      availableBalance !== null &&
      availableBalance !== ''
    ) {
      const numericAvail = Number(availableBalance);
      if (!Number.isFinite(numericAvail)) {
        return res.status(400).json({ error: 'Available balance must be a valid number' });
      }
      const { totalIncome, totalSpend } = await computeUserLedger(user._id, user.initialBalance);
      user.initialBalance = numericAvail - totalIncome + totalSpend;
    }

    if (typeof password === 'string' && password.length > 0) {
      if (password.trim().length < 6) {
        return res.status(400).json({ error: 'New password must be at least 6 characters' });
      }
      user.passwordHash = hashPassword(password.trim());
    }

    await user.save();
    const { availableBalance: currentBalance, totalIncome, totalSpend } = await computeUserLedger(
      user._id,
      user.initialBalance
    );

    res.json({
      user: serializeUser(user, {
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance: currentBalance,
        banks: user.banks,
        settings: normalizeSettings(user.settings)
      }),
      summary: { availableBalance: currentBalance, totalSpend, totalIncome }
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Self-service account & data deletion (Google Play Account Deletion Policy)
app.delete('/api/profile', requireAuth, async (req, res) => {
  try {
    const password = req.body?.password;
    if (typeof password !== 'string' || !password) {
      return res.status(400).json({ error: 'Current password is required to delete your account' });
    }
    if (!verifyPassword(password, req.user.passwordHash)) {
      return res.status(401).json({ error: 'Incorrect password' });
    }

    const userId = req.user._id;
    await Promise.all([
      Transaction.deleteMany({ userId }),
      SupportNote.deleteMany({ userId }),
      ContactMessage.deleteMany({ senderUserId: userId }),
      User.findByIdAndDelete(userId)
    ]);

    res.json({ deleted: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/profile/banks', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const { bankName, accountMask, accountType, balance, accentColor } = req.body;
    if (typeof bankName !== 'string' || !bankName.trim()) {
      return res.status(400).json({ error: 'Bank name is required' });
    }
    const cleanMask = String(accountMask ?? '').replace(/\s+/g, '');
    if (!cleanMask) {
      return res.status(400).json({ error: 'Account last 4 digits are required' });
    }
    const validTypes = ['Checking', 'Savings', 'UPI / Wallet', 'Credit'];
    const resolvedType = validTypes.includes(accountType) ? accountType : 'Checking';
    const numericBalance = Number(balance ?? 0);
    if (!Number.isFinite(numericBalance)) {
      return res.status(400).json({ error: 'Bank balance must be a valid number' });
    }

    user.banks.push({
      bankName: bankName.trim(),
      accountMask: `•••• ${cleanMask.slice(-4)}`,
      accountType: resolvedType,
      balance: numericBalance,
      accentColor: typeof accentColor === 'string' && accentColor.trim() ? accentColor.trim() : '#2563EB'
    });
    await user.save();
    res.status(201).json(user.banks);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/profile/banks/:bankId', requireAuth, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.bankId)) {
      return res.status(400).json({ error: 'Invalid bank ID' });
    }
    const beforeCount = req.user.banks.length;
    req.user.banks = req.user.banks.filter((b) => String(b._id) !== req.params.bankId);
    if (req.user.banks.length === beforeCount) {
      return res.status(404).json({ error: 'Bank account not found' });
    }
    await req.user.save();
    res.json(req.user.banks);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Settings (guard custom themes behind entitlement and persist cleanly)
app.put('/api/settings', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const entitlements = normalizeEntitlements(user.entitlements);
    const currentSettings = normalizeSettings(user.settings);
    const validThemes = ['paper', 'orange', 'matcha', 'midnight', 'custom'];
    const currentTheme = validThemes.includes(currentSettings.theme)
      ? currentSettings.theme
      : 'paper';

    const validPatterns = ['dots', 'lined', 'grid', 'plain'];
    const updates = {};

    if (req.body?.theme !== undefined) {
      const incomingTheme = req.body.theme === 'blueprint' ? 'orange' : req.body.theme;
      if (!validThemes.includes(incomingTheme)) {
        return res.status(400).json({ error: 'Invalid theme' });
      }
      if (incomingTheme !== 'paper' && !entitlements.customThemes) {
        return res.status(403).json({
          error: 'Custom themes require admin access. Enable Themes in Admin Console first.'
        });
      }
      updates.theme = incomingTheme;
    }

    if (req.body?.customTheme !== undefined) {
      if (!entitlements.customThemes) {
        return res.status(403).json({
          error: 'Custom themes require admin access. Enable Themes in Admin Console first.'
        });
      }
      const rawCustom = req.body.customTheme;
      if (!rawCustom || typeof rawCustom !== 'object') {
        return res.status(400).json({ error: 'Invalid customTheme payload' });
      }
      const hexRegex = /^#[0-9a-fA-F]{6}$/;
      const existingCustom = currentSettings.customTheme || {};
      const nextCustom = {
        bg: existingCustom.bg || '#F5F0FF',
        card: existingCustom.card || '#FFFFFF',
        ink: existingCustom.ink || '#1E1B4B',
        obsidian: existingCustom.obsidian || '#312E81',
        lime: existingCustom.lime || '#F472B6'
      };
      for (const key of ['bg', 'card', 'ink', 'obsidian', 'lime']) {
        if (rawCustom[key] !== undefined) {
          if (typeof rawCustom[key] !== 'string' || !hexRegex.test(rawCustom[key].trim())) {
            return res.status(400).json({ error: `Invalid hex color for ${key}` });
          }
          nextCustom[key] = rawCustom[key].trim();
        }
      }
      updates.customTheme = nextCustom;
    }

    if (req.body?.paperPattern !== undefined) {
      if (!validPatterns.includes(req.body.paperPattern)) {
        return res.status(400).json({ error: 'Invalid paper pattern' });
      }
      updates.paperPattern = req.body.paperPattern;
    }

    if (req.body?.inkColor !== undefined && typeof req.body.inkColor === 'string') {
      updates.inkColor = req.body.inkColor.trim();
    }
    if (req.body?.accentInk !== undefined && typeof req.body.accentInk === 'string') {
      updates.accentInk = req.body.accentInk.trim();
    }

    if (req.body?.sketchIntensity !== undefined) {
      const val = Number(req.body.sketchIntensity);
      if (!Number.isFinite(val) || val < 0 || val > 100) {
        return res.status(400).json({ error: 'Sketch intensity must be between 0 and 100' });
      }
      updates.sketchIntensity = val;
    }

    if (req.body?.fontScale !== undefined) {
      const scale = Number(req.body.fontScale);
      if (!Number.isFinite(scale) || scale < 0.9 || scale > 1.15) {
        return res.status(400).json({ error: 'Font scale must be between 0.9 and 1.15' });
      }
      updates.fontScale = scale;
    }

    if (req.body?.currencySymbol !== undefined) {
      if (typeof req.body.currencySymbol !== 'string' || !req.body.currencySymbol.trim() || req.body.currencySymbol.trim().length > 4) {
        return res.status(400).json({ error: 'Invalid currency symbol' });
      }
      updates.currencySymbol = req.body.currencySymbol.trim();
    }

    if (req.body?.appLockEnabled !== undefined) {
      updates.appLockEnabled = Boolean(req.body.appLockEnabled);
    }

    if (req.body?.appLockPin !== undefined) {
      const pin = String(req.body.appLockPin);
      if (!/^\d{4}$/.test(pin)) {
        return res.status(400).json({ error: 'App Lock PIN must be exactly 4 digits' });
      }
      updates.appLockPin = pin;
    }

    const nextTheme = updates.theme
      ? entitlements.customThemes || updates.theme === 'paper'
        ? updates.theme
        : currentTheme
      : currentTheme;

    user.settings = {
      ...currentSettings,
      ...updates,
      theme: nextTheme
    };
    user.markModified('settings');
    await user.save();
    res.json(normalizeSettings(user.settings));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// News Banners
app.get('/api/news', requireAuth, async (req, res) => {
  try {
    const banners = await NewsBanner.find({ isActive: true })
      .sort({ createdAt: -1 })
      .limit(5);
    res.json(banners);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/news', requireCreatorKey, async (req, res) => {
  try {
    const banners = await NewsBanner.find().sort({ createdAt: -1 });
    res.json(banners);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/news', requireCreatorKey, async (req, res) => {
  try {
    const { badge, message, actionPage, actionLabel } = req.body;
    if (!message?.trim()) {
      return res.status(400).json({ error: 'Announcement message is required' });
    }
    const validPages = ['', 'home', 'transactions', 'add', 'profile', 'settings', 'creator'];
    const cleanPage = typeof actionPage === 'string' ? actionPage.trim() : '';
    if (!validPages.includes(cleanPage)) {
      return res.status(400).json({ error: 'Invalid target page' });
    }
    const created = await NewsBanner.create({
      badge: badge?.trim() || 'NEWS',
      message: message.trim(),
      actionPage: cleanPage,
      actionLabel: actionLabel?.trim() || '',
      isActive: true
    });
    res.status(201).json(created);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/admin/news/:id/toggle', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid banner ID' });
    }
    const item = await NewsBanner.findById(req.params.id);
    if (!item) return res.status(404).json({ error: 'Banner not found' });
    item.isActive = !item.isActive;
    await item.save();
    res.json(item);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/news/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid banner ID' });
    }
    const deleted = await NewsBanner.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Banner not found' });
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Creator UPI Support Wall
app.get('/api/support', requireAuth, async (req, res) => {
  try {
    const notes = await SupportNote.find({ status: 'recorded' })
      .sort({ createdAt: -1 })
      .limit(25);
    res.json(notes);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/support/upi', requireAuth, async (req, res) => {
  try {
    const { supporterName, amount, message, upiId, utrReference } = req.body;
    const numericAmount = Number(amount);

    if (!Number.isFinite(numericAmount) || numericAmount < 1) {
      return res.status(400).json({ error: 'Support amount must be at least ₹1' });
    }
    if (!upiId?.trim()) {
      return res.status(400).json({ error: 'Creator UPI ID is required' });
    }
    if (!utrReference?.trim() || utrReference.trim().length < 6) {
      return res
        .status(400)
        .json({ error: 'Enter a valid UPI UTR / Transaction Reference ID' });
    }

    const saved = await SupportNote.create({
      userId: req.user._id,
      supporterName: supporterName?.trim() || req.user.name || 'Anonymous Supporter',
      amount: numericAmount,
      currency: 'INR',
      paymentMethod: 'UPI',
      upiId: upiId.trim(),
      utrReference: utrReference.trim(),
      message: message?.trim() || '',
      status: 'recorded'
    });

    res.status(201).json(saved);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Anonymous Contact & Inbox Endpoints
app.post('/api/support/contact', requireAuth, async (req, res) => {
  try {
    const { senderName, topic, message } = req.body;
    if (!message || !message.trim()) {
      return res.status(400).json({ error: 'Message content is required' });
    }

    const saved = await ContactMessage.create({
      senderUserId: req.user._id,
      senderName: senderName?.trim() || 'Anonymous User',
      topic: topic || 'Feedback',
      message: message.trim()
    });

    res.status(201).json({
      id: saved._id,
      topic: saved.topic,
      createdAt: saved.createdAt,
      status: 'delivered_anonymously'
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/support/contact/mine', requireAuth, async (req, res) => {
  try {
    const mine = await ContactMessage.find({ senderUserId: req.user._id })
      .select('topic message adminReply repliedAt createdAt')
      .sort({ createdAt: -1 })
      .limit(20);
    res.json(mine);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/support/contact', requireCreatorKey, async (req, res) => {
  try {
    const messages = await ContactMessage.find()
      .select('-senderUserId')
      .sort({ createdAt: -1 })
      .limit(100);
    res.json(messages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/support/contact/:id/reply', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid message ID' });
    }
    const { reply } = req.body;
    if (!reply || !reply.trim()) {
      return res.status(400).json({ error: 'Reply text is required' });
    }

    const updated = await ContactMessage.findByIdAndUpdate(
      req.params.id,
      {
        adminReply: reply.trim(),
        repliedAt: new Date(),
        isRead: true
      },
      { new: true }
    ).select('-senderUserId');

    if (!updated) {
      return res.status(404).json({ error: 'Message not found' });
    }

    res.json(updated);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/support/contact/:id/read', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid message ID' });
    }
    const msg = await ContactMessage.findByIdAndUpdate(
      req.params.id,
      { isRead: true },
      { new: true }
    ).select('-senderUserId');
    if (!msg) return res.status(404).json({ error: 'Message not found' });
    res.json(msg);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/support/contact/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid message ID' });
    }
    const deleted = await ContactMessage.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Message not found' });
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Admin Console Endpoints (CRUD & Feature Access Only; no personal/financial user data)
app.get('/api/admin/overview', requireCreatorKey, async (req, res) => {
  try {
    const [rawUsers, transactions, totalTransactions, volumeAgg, supporters, messages] =
      await Promise.all([
        User.find()
          .select('_id aliasName accountTier entitlements createdAt')
          .sort({ createdAt: -1 }),
        Transaction.find().sort({ date: -1 }).limit(200),
        Transaction.countDocuments(),
        Transaction.aggregate([
          { $match: { isDeleted: false } },
          { $group: { _id: null, total: { $sum: '$amount' } } }
        ]),
        SupportNote.find().sort({ createdAt: -1 }),
        ContactMessage.find().select('-senderUserId').sort({ createdAt: -1 })
      ]);

    const users = rawUsers.map((u) => ({
      _id: u._id,
      aliasName: u.aliasName,
      accountTier: u.accountTier || 'free',
      entitlements: normalizeEntitlements(u.entitlements),
      createdAt: u.createdAt
    }));

    const totalVolume = volumeAgg[0]?.total || 0;
    const totalUpiSupport = supporters.reduce((sum, s) => sum + Number(s.amount || 0), 0);

    res.json({
      stats: {
        totalUsers: users.length,
        totalTransactions,
        totalVolume,
        totalUpiSupport,
        unreadMessages: messages.filter((m) => !m.isRead).length
      },
      users,
      transactions,
      supporters,
      messages
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/users', requireCreatorKey, async (req, res) => {
  try {
    const { aliasName, password } = req.body;
    if (!aliasName?.trim() || !password || password.length < 6) {
      return res
        .status(400)
        .json({ error: 'Alias and password (min 6 chars) are required' });
    }
    const cleanAlias = aliasName.trim().toLowerCase();
    const exists = await User.findOne({ aliasName: cleanAlias });
    if (exists) {
      return res.status(409).json({ error: 'Alias already exists' });
    }

    const nextCycle = new Date();
    nextCycle.setDate(nextCycle.getDate() + 30);

    const created = await User.create({
      name: 'User',
      aliasName: cleanAlias,
      passwordHash: hashPassword(password),
      accountTier: 'free',
      entitlements: {
        smsAutoSync: false,
        customThemes: false,
        premiumVault: false
      },
      cycleEndDate: nextCycle,
      initialBalance: 0,
      monthlyBudget: 0,
      banks: []
    });

    res.status(201).json({
      _id: created._id,
      aliasName: created.aliasName,
      accountTier: created.accountTier,
      entitlements: normalizeEntitlements(created.entitlements),
      createdAt: created.createdAt
    });
  } catch (err) {
    if (err?.code === 11000) {
      return res.status(409).json({ error: 'Alias already exists' });
    }
    res.status(400).json({ error: err.message });
  }
});

app.put('/api/admin/users/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid user ID' });
    }
    const { aliasName, password } = req.body;
    const targetUser = await User.findById(req.params.id);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (aliasName !== undefined) {
      if (typeof aliasName !== 'string' || !aliasName.trim()) {
        return res.status(400).json({ error: 'Alias cannot be empty' });
      }
      const cleanAlias = aliasName.trim().toLowerCase();
      const taken = await User.findOne({
        aliasName: cleanAlias,
        _id: { $ne: targetUser._id }
      });
      if (taken) {
        return res.status(409).json({ error: 'Alias already in use' });
      }
      targetUser.aliasName = cleanAlias;
    }

    if (typeof password === 'string' && password.length > 0) {
      if (password.trim().length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
      }
      targetUser.passwordHash = hashPassword(password.trim());
    }

    await targetUser.save();
    res.json({
      _id: targetUser._id,
      aliasName: targetUser.aliasName,
      accountTier: targetUser.accountTier || 'free',
      entitlements: normalizeEntitlements(targetUser.entitlements),
      createdAt: targetUser.createdAt
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/admin/users/:id/access', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid user ID' });
    }
    const { accountTier, entitlements } = req.body;
    const targetUser = await User.findById(req.params.id);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    const current = normalizeEntitlements(targetUser.entitlements);
    const nextEntitlements =
      entitlements && typeof entitlements === 'object'
        ? {
            smsAutoSync:
              typeof entitlements.smsAutoSync === 'boolean'
                ? entitlements.smsAutoSync
                : current.smsAutoSync,
            customThemes:
              typeof entitlements.customThemes === 'boolean'
                ? entitlements.customThemes
                : current.customThemes,
            premiumVault:
              typeof entitlements.premiumVault === 'boolean'
                ? entitlements.premiumVault
                : current.premiumVault
          }
        : current;

    targetUser.entitlements = nextEntitlements;
    targetUser.markModified('entitlements');

    if (accountTier === 'free' || accountTier === 'premium') {
      targetUser.accountTier = accountTier;
    } else {
      targetUser.accountTier = Object.values(nextEntitlements).some(Boolean)
        ? 'premium'
        : 'free';
    }

    await targetUser.save();

    res.json({
      _id: targetUser._id,
      aliasName: targetUser.aliasName,
      accountTier: targetUser.accountTier,
      entitlements: normalizeEntitlements(targetUser.entitlements),
      createdAt: targetUser.createdAt
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/users/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid user ID' });
    }
    const deleted = await User.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'User not found' });
    await Promise.all([
      Transaction.deleteMany({ userId: req.params.id }),
      SupportNote.deleteMany({ userId: req.params.id }),
      ContactMessage.deleteMany({ senderUserId: req.params.id })
    ]);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/transactions/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid transaction ID' });
    }
    const deleted = await Transaction.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Transaction not found' });
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/support/:id', requireCreatorKey, async (req, res) => {
  try {
    if (!mongoose.isValidObjectId(req.params.id)) {
      return res.status(400).json({ error: 'Invalid support note ID' });
    }
    const deleted = await SupportNote.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Support note not found' });
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.use((req, res) => {
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` });
});

app.use((err, _req, res, next) => {
  if (res.headersSent) {
    return next(err);
  }
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON request body' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload is too large' });
  }
  if (err?.name === 'CastError') {
    return res.status(400).json({ error: 'Invalid identifier format' });
  }
  if (err?.name === 'ValidationError') {
    return res.status(400).json({ error: err.message || 'Validation failed' });
  }
  if (err?.code === 11000) {
    return res.status(409).json({ error: 'Duplicate resource conflict' });
  }
  if (err?.message?.includes('CORS')) {
    return res.status(403).json({ error: err.message });
  }
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 600
    ? err.status
    : 500;
  if (status >= 500) {
    console.error('Unhandled server error:', err);
  }
  return res.status(status).json({
    error: status >= 500 ? 'Internal server error. Please try again.' : err?.message || 'Request error'
  });
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('Uncaught exception:', err);
});

const PORT = process.env.PORT || 5000;
if (!process.env.VERCEL) {
  ensureDbConnected()
    .then(() => {
      console.log('MongoDB Connected -> FinTrack Database Ready');
      app.listen(PORT, () => console.log(`API running on http://localhost:${PORT}`));
    })
    .catch((err) => console.error('MongoDB Connection Error:', err));
}

export default app;