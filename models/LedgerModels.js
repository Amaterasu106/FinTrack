import mongoose from 'mongoose';

const BankAccountSchema = new mongoose.Schema(
  {
    bankName: { type: String, required: true, trim: true },
    accountMask: { type: String, required: true },
    accountType: {
      type: String,
      enum: ['Checking', 'Savings', 'UPI / Wallet', 'Credit'],
      default: 'Checking'
    },
    balance: { type: Number, default: 0 },
    accentColor: { type: String, default: '#2563EB' }
  },
  { _id: true }
);

const EntitlementsSchema = new mongoose.Schema(
  {
    smsAutoSync: { type: Boolean, default: false },
    customThemes: { type: Boolean, default: false },
    premiumVault: { type: Boolean, default: false }
  },
  { _id: false }
);

const UserSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, default: 'Guest' },
    aliasName: { type: String, required: true, unique: true, lowercase: true, trim: true },
    avatarUrl: {
      type: String,
      default: '/creator.png'
    },
    passwordHash: { type: String, required: true },
    accountTier: { type: String, enum: ['free', 'premium'], default: 'free' },
    entitlements: {
      type: EntitlementsSchema,
      default: () => ({
        smsAutoSync: false,
        customThemes: false,
        premiumVault: false
      })
    },
    cycleEndDate: { type: Date, required: true },
    monthlyBudget: { type: Number, default: 45000 },
    initialBalance: { type: Number, default: 65000 },
    banks: [BankAccountSchema],
    settings: {
      theme: {
        type: String,
        enum: ['paper', 'orange', 'matcha', 'midnight', 'custom'],
        default: 'paper'
      },
      customTheme: {
        bg: { type: String, default: '#F5F0FF' },
        card: { type: String, default: '#FFFFFF' },
        ink: { type: String, default: '#1E1B4B' },
        obsidian: { type: String, default: '#312E81' },
        lime: { type: String, default: '#F472B6' }
      },
      paperPattern: {
        type: String,
        enum: ['dots', 'lined', 'grid', 'plain'],
        default: 'plain'
      },
      inkColor: { type: String, default: '#141312' },
      accentInk: { type: String, default: '#B8F226' },
      sketchIntensity: { type: Number, min: 0, max: 100, default: 65 },
      fontScale: { type: Number, min: 0.9, max: 1.15, default: 1 },
      currencySymbol: { type: String, default: '₹' },
      appLockEnabled: { type: Boolean, default: false },
      appLockPin: { type: String, default: '1234' }
    }
  },
  { timestamps: true }
);

const TransactionSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    amount: { type: Number, required: true, min: 0.01 },
    type: { type: String, enum: ['expense', 'income'], required: true },
    reason: { type: String, required: true, trim: true },
    category: { type: String, trim: true, default: 'General' },
    categoryIcon: { type: String, default: 'Receipt' },
    note: { type: String, trim: true, default: '' },
    bankId: { type: mongoose.Schema.Types.ObjectId, default: null },
    date: { type: Date, default: Date.now },
    source: { type: String, enum: ['manual', 'sms'], default: 'manual' },
    smsRef: { type: String, trim: true, default: null, index: true },
    isDeleted: { type: Boolean, default: false, index: true },
    deletedAt: { type: Date, default: null }
  },
  { timestamps: true }
);

export const User = mongoose.model('User', UserSchema);
export const Transaction = mongoose.model('Transaction', TransactionSchema);