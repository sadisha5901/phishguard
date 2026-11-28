const path = require('path');
const express = require('express');
const mongoose = require('mongoose');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { nanoid } = require('nanoid');
const { analyzeUrl } = require('./lib/scanner');
const ScanReport = require('./models/ScanReport');

const app = express();
const PORT = process.env.PORT || 8080;
const MONGODB_URI = process.env.MONGODB || process.env.MONGO_URL || '';

// In-memory fallback if MongoDB is not configured
const memoryStore = new Map();
let dbReady = false;

async function connectDb() {
  if (!MONGODB_URI) {
    console.log('[db] No MONGODB URI provided; using in-memory store.');
    return;
  }
  try {
    await mongoose.connect(MONGODB_URI);
    dbReady = true;
    console.log('[db] Connected to MongoDB');
  } catch (err) {
    console.error('[db] MongoDB connection error:', err.message);
  }
}

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const scanLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many scan requests. Please wait a few minutes.' }
});

app.get('/api/ads', (req, res) => {
  res.json({
    top: process.env.ADSTERRA_TOP || '',
    mid: process.env.ADSTERRA_MID || '',
    footer: process.env.ADSTERRA_FOOTER || ''
  });
});

app.post('/api/scan', scanLimiter, async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string' || url.length > 1000) {
    return res.status(400).json({ error: 'Please provide a valid URL (max 1000 chars).' });
  }

  try {
    const result = await analyzeUrl(url);
    const reportId = nanoid(10);
    const record = {
      reportId,
      inputUrl: result.inputUrl,
      finalUrl: result.finalUrl,
      hostname: result.hostname,
      riskScore: result.riskScore,
      verdict: result.verdict,
      summary: result.summary,
      result,
      createdAt: new Date()
    };

    if (dbReady) {
      await ScanReport.create(record);
    } else {
      memoryStore.set(reportId, record);
    }

    return res.json({ reportId, ...result });
  } catch (err) {
    return res.status(400).json({ error: err.message || 'Failed to scan URL.' });
  }
});

app.get('/api/report/:id', async (req, res) => {
  const id = String(req.params.id || '').trim();
  if (!id) return res.status(400).json({ error: 'Missing report ID' });

  try {
    let doc = null;
    if (dbReady) {
      doc = await ScanReport.findOne({ reportId: id }).lean();
    } else {
      doc = memoryStore.get(id) || null;
    }
    if (!doc) return res.status(404).json({ error: 'Report not found or expired.' });
    return res.json({ reportId: doc.reportId, ...doc.result });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/recent', async (req, res) => {
  try {
    if (dbReady) {
      const items = await ScanReport.find({})
        .sort({ createdAt: -1 })
        .limit(8)
        .select('reportId hostname riskScore verdict createdAt -_id')
        .lean();
      return res.json({ items });
    }
    const items = Array.from(memoryStore.values())
      .slice(-8)
      .reverse()
      .map(({ reportId, hostname, riskScore, verdict, createdAt }) => ({
        reportId,
        hostname,
        riskScore,
        verdict,
        createdAt
      }));
    return res.json({ items });
  } catch (err) {
    return res.json({ items: [] });
  }
});

app.get('/report/:id', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

connectDb().then(() => {
  app.listen(PORT, () => {
    console.log(`[server] PhishGuard Link Analyzer listening on port ${PORT}`);
  });
});
