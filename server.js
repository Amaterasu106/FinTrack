import express from 'express';
import mongoose from 'mongoose';
import cors from 'cors';
import crypto from 'crypto';
import dotenv from 'dotenv';
import { User, Transaction } from './models/LedgerModels.js';

dotenv.config();

const app = express();
app.use(
  cors({
    origin: '*',
    credentials: true
  })
);
app.use(express.json({ limit: '5mb' }));

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/inkledger_pro';
const AUTH_SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');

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
    res.status(500).json({ error: `Database connection error: ${err.message}` });
  }
});

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHex] = storedHash.split(':');
  const candidateBuf = crypto.scryptSync(password, salt, 64);
  const originalBuf = Buffer.from(originalHex, 'hex');
  if (candidateBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(candidateBuf, originalBuf);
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
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', AUTH_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  if (!parsed.exp || Date.now() > parsed.exp) return null;
  return parsed.sub;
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

function normalizeEntitlements(raw) {
  return {
    smsAutoSync: Boolean(raw?.smsAutoSync),
    customThemes: Boolean(raw?.customThemes),
    premiumVault: Boolean(raw?.premiumVault)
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
  if (!process.env.CREATOR_INBOX_KEY || key !== process.env.CREATOR_INBOX_KEY) {
    return res.status(403).json({ error: 'Invalid Creator / Admin Secret Key' });
  }
  next();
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

// Auth Endpoints
app.post('/api/auth/register', async (req, res) => {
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
      user: {
        _id: user._id,
        name: user.name,
        aliasName: user.aliasName,
        avatarUrl: user.avatarUrl,
        availableBalance: 0,
        accountTier: user.accountTier,
        entitlements: normalizeEntitlements(user.entitlements)
      }
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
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
      user: {
        _id: user._id,
        name: user.name,
        aliasName: user.aliasName,
        avatarUrl: user.avatarUrl,
        accountTier: user.accountTier || 'free',
        entitlements: normalizeEntitlements(user.entitlements)
      }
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
      user: {
        _id: user._id,
        name: user.name,
        aliasName: user.aliasName,
        avatarUrl: user.avatarUrl,
        accountTier: user.accountTier || 'free',
        entitlements: normalizeEntitlements(user.entitlements),
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance,
        banks: user.banks,
        settings: user.settings
      },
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
    if (!amount || Number(amount) <= 0) {
      return res.status(400).json({ error: 'Amount must be greater than 0' });
    }
    const tx = await Transaction.create({
      userId: req.user._id,
      amount: Number(amount),
      type,
      reason,
      category: category || 'General',
      note: note || '',
      bankId: bankId || null,
      date: date || new Date(),
      source: source === 'sms' ? 'sms' : 'manual',
      smsRef: smsRef || null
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

    const refs = items.map((i) => i.smsRef).filter(Boolean);
    const existing = await Transaction.find({
      userId: req.user._id,
      smsRef: { $in: refs }
    }).select('smsRef');
    const existingRefs = new Set(existing.map((e) => e.smsRef));

    const docsToInsert = items
      .filter((item) => Number(item.amount) > 0 && item.smsRef && !existingRefs.has(item.smsRef))
      .map((item) => ({
        userId: req.user._id,
        amount: Number(item.amount),
        type: item.type === 'income' ? 'income' : 'expense',
        reason: String(item.title || item.reason || 'SMS Transaction').trim(),
        category: item.category || 'UPI / Bank',
        note: item.note || 'Auto-synced via SMS',
        date: item.date ? new Date(item.date) : new Date(),
        source: 'sms',
        smsRef: String(item.smsRef).trim()
      }));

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
      user: {
        _id: user._id,
        name: user.name,
        aliasName: user.aliasName,
        avatarUrl: user.avatarUrl,
        accountTier: user.accountTier || 'free',
        entitlements: normalizeEntitlements(user.entitlements),
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance,
        banks: user.banks,
        settings: user.settings
      },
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

    if (name) user.name = name.trim();
    if (aliasName) user.aliasName = aliasName.trim().toLowerCase();
    if (avatarUrl) user.avatarUrl = avatarUrl;
    if (cycleEndDate) user.cycleEndDate = new Date(cycleEndDate);
    if (typeof monthlyBudget !== 'undefined' && Number(monthlyBudget) >= 0) {
      user.monthlyBudget = Number(monthlyBudget);
    }

    if (
      availableBalance !== undefined &&
      availableBalance !== null &&
      availableBalance !== '' &&
      !Number.isNaN(Number(availableBalance))
    ) {
      const { totalIncome, totalSpend } = await computeUserLedger(user._id, user.initialBalance);
      user.initialBalance = Number(availableBalance) - totalIncome + totalSpend;
    }

    if (password && password.trim().length >= 6) {
      user.passwordHash = hashPassword(password.trim());
    }

    await user.save();
    const { availableBalance: currentBalance, totalIncome, totalSpend } = await computeUserLedger(
      user._id,
      user.initialBalance
    );

    res.json({
      user: {
        _id: user._id,
        name: user.name,
        aliasName: user.aliasName,
        avatarUrl: user.avatarUrl,
        accountTier: user.accountTier || 'free',
        entitlements: normalizeEntitlements(user.entitlements),
        cycleEndDate: user.cycleEndDate,
        monthlyBudget: user.monthlyBudget,
        initialBalance: user.initialBalance,
        availableBalance: currentBalance,
        banks: user.banks,
        settings: user.settings
      },
      summary: { availableBalance: currentBalance, totalSpend, totalIncome }
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/profile/banks', requireAuth, async (req, res) => {
  try {
    const user = req.user;
    const { bankName, accountMask, accountType, balance, accentColor } = req.body;
    user.banks.push({
      bankName,
      accountMask: `•••• ${String(accountMask).slice(-4)}`,
      accountType: accountType || 'Checking',
      balance: Number(balance) || 0,
      accentColor: accentColor || '#2563EB'
    });
    await user.save();
    res.status(201).json(user.banks);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/profile/banks/:bankId', requireAuth, async (req, res) => {
  try {
    req.user.banks = req.user.banks.filter((b) => String(b._id) !== req.params.bankId);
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
    const currentSettings = user.settings?.toObject
      ? user.settings.toObject()
      : { ...(user.settings || {}) };
    const currentTheme = currentSettings.theme || 'paper';

    if (req.body?.theme && req.body.theme !== 'paper' && !entitlements.customThemes) {
      return res.status(403).json({
        error: 'Custom themes require admin access. Enable Themes in Admin Console first.'
      });
    }

    const nextTheme = req.body?.theme
      ? entitlements.customThemes || req.body.theme === 'paper'
        ? req.body.theme
        : currentTheme
      : currentTheme;

    user.settings = {
      ...currentSettings,
      ...req.body,
      theme: nextTheme
    };
    user.markModified('settings');
    await user.save();
    res.json(user.settings);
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
    const created = await NewsBanner.create({
      badge: badge?.trim() || 'NEWS',
      message: message.trim(),
      actionPage: actionPage || '',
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
    await NewsBanner.findByIdAndDelete(req.params.id);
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

    if (!numericAmount || numericAmount < 1) {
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
    const messages = await ContactMessage.find().sort({ createdAt: -1 }).limit(100);
    res.json(messages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/support/contact/:id/reply', requireCreatorKey, async (req, res) => {
  try {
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
    );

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
    const msg = await ContactMessage.findByIdAndUpdate(
      req.params.id,
      { isRead: true },
      { new: true }
    );
    if (!msg) return res.status(404).json({ error: 'Message not found' });
    res.json(msg);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/support/contact/:id', requireCreatorKey, async (req, res) => {
  try {
    await ContactMessage.findByIdAndDelete(req.params.id);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Admin Console Endpoints (CRUD & Feature Access Only; no personal/financial user data)
app.get('/api/admin/overview', requireCreatorKey, async (req, res) => {
  try {
    const [rawUsers, transactions, supporters, messages] = await Promise.all([
      User.find().select('_id aliasName accountTier entitlements createdAt').sort({ createdAt: -1 }),
      Transaction.find().sort({ date: -1 }).limit(200),
      SupportNote.find().sort({ createdAt: -1 }),
      ContactMessage.find().sort({ createdAt: -1 })
    ]);

    const users = rawUsers.map((u) => ({
      _id: u._id,
      aliasName: u.aliasName,
      accountTier: u.accountTier || 'free',
      entitlements: normalizeEntitlements(u.entitlements),
      createdAt: u.createdAt
    }));

    const totalVolume = transactions
      .filter((t) => !t.isDeleted)
      .reduce((sum, t) => sum + Number(t.amount || 0), 0);

    const totalUpiSupport = supporters.reduce((sum, s) => sum + Number(s.amount || 0), 0);

    res.json({
      stats: {
        totalUsers: users.length,
        totalTransactions: transactions.length,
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
    res.status(400).json({ error: err.message });
  }
});

app.put('/api/admin/users/:id', requireCreatorKey, async (req, res) => {
  try {
    const { aliasName, password } = req.body;
    const targetUser = await User.findById(req.params.id);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (aliasName?.trim()) {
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

    if (password && password.trim().length >= 6) {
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
    const { accountTier, entitlements } = req.body;
    const targetUser = await User.findById(req.params.id);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (accountTier === 'free' || accountTier === 'premium') {
      targetUser.accountTier = accountTier;
    }

    if (entitlements && typeof entitlements === 'object') {
      const current = normalizeEntitlements(targetUser.entitlements);
      targetUser.entitlements = {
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
      };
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

app.delete('/api/admin/users/:id', requireCreatorKey, async (req, res) => {
  try {
    await Transaction.deleteMany({ userId: req.params.id });
    await User.findByIdAndDelete(req.params.id);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/transactions/:id', requireCreatorKey, async (req, res) => {
  try {
    await Transaction.findByIdAndDelete(req.params.id);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.delete('/api/admin/support/:id', requireCreatorKey, async (req, res) => {
  try {
    await SupportNote.findByIdAndDelete(req.params.id);
    res.json({ deleted: true, id: req.params.id });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.patch('/api/admin/users/:id/access', requireCreatorKey, async (req, res) => {
  try {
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