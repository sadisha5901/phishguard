const mongoose = require('mongoose');

const scanReportSchema = new mongoose.Schema({
  reportId: { type: String, required: true, unique: true, index: true },
  inputUrl: { type: String, required: true },
  finalUrl: { type: String, required: true },
  hostname: { type: String, required: true },
  riskScore: { type: Number, required: true },
  verdict: { type: String, required: true },
  summary: { type: String, required: true },
  result: { type: mongoose.Schema.Types.Mixed, required: true },
  createdAt: { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 }
});

module.exports = mongoose.model('ScanReport', scanReportSchema);
