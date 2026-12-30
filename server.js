import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import mongoose from 'mongoose';
import multer from 'multer';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';

const app = express();
app.set('trust proxy', 1); // Render runs behind a proxy
// CLIENT_URL: the live site address(es), comma separated. Localhost is always allowed.
const origins = ['http://localhost:5173','http://localhost:8081', ...(process.env.CLIENT_URL || '').split(',').map(u => u.trim().replace(/\/$/, '')).filter(Boolean)];
app.use(cors({ origin: origins }));
app.use(express.json());

const Notice = mongoose.model('Notice', new mongoose.Schema({
  titleEn: { type: String, required: true },
  titleKn: { type: String, required: true },
  titleHi: { type: String, required: true },
  active: { type: Boolean, default: true },
}, { timestamps: true }));

const text = { kn: String, en: String, hi: String };
const Course = mongoose.model('Course', new mongoose.Schema({
  name: text, description: text, category: text, eligibility: text,
  duration: text, mode: text, centre: text, fee: text,
  active: { type: Boolean, default: true },
}, { timestamps: true }));

const t = (kn, en, hi) => ({ kn, en, hi });
async function seedSamples() {
  if (process.env.SEED_SAMPLE !== 'true' || await Course.exists({})) return;
  const soon = t('ಶೀಘ್ರದಲ್ಲೇ', 'To be announced', 'जल्द घोषित होगा');
  const sample = (name, category) => ({
    name, category, description: t('ಮಾದರಿ ಕೋರ್ಸ್', 'Sample course for demo', 'डेमो के लिए नमूना कोर्स'),
    eligibility: soon, duration: soon, mode: soon, centre: soon, fee: soon,
  });
  const digital = t('ಕಂಪ್ಯೂಟರ್ ಕೌಶಲ್ಯ', 'Computer skills', 'कंप्यूटर कौशल');
  const language = t('ಭಾಷಾ ಕೌಶಲ್ಯ', 'Language skills', 'भाषा कौशल');
  await Course.insertMany([
    sample(t('ಕಂಪ್ಯೂಟರ್ ತರಬೇತಿ', 'Computer Training', 'कंप्यूटर प्रशिक्षण'), digital),
    sample(t('ಕನ್ನಡ ಟೈಪಿಂಗ್', 'Kannada Typing', 'कन्नड़ टाइपिंग'), language),
    sample(t('ಸ್ಪೋಕನ್ ಇಂಗ್ಲಿಷ್', 'Spoken English', 'स्पोकन इंग्लिश'), language),
  ]);
}

app.get('/api/courses', async (req, res) => {
  try {
    res.json(await Course.find({ active: true }).sort({ createdAt: 1 }));
  } catch {
    res.status(500).json({ message: 'Could not load courses' });
  }
});

const { JWT_SECRET, OTP_DEV } = process.env;
if (!JWT_SECRET) throw new Error('Set JWT_SECRET in .env');

const otps = new Map(); // single server only
app.post('/api/otp/send', (req, res) => {
  const mobile = String(req.body.mobile || '');
  if (!/^[6-9]\d{9}$/.test(mobile)) return res.status(400).json({ message: 'Enter a valid mobile number' });
  if (Date.now() - (otps.get(mobile)?.at || 0) < 60000) return res.status(429).json({ message: 'Wait one minute and try again' });
  if (OTP_DEV !== 'true') return res.status(503).json({ message: 'SMS service is not connected yet' });
  const otp = String(crypto.randomInt(100000, 1000000));
  otps.set(mobile, { otp, at: Date.now(), tries: 0 });
  res.json({ devOtp: otp });
});

app.post('/api/otp/verify', (req, res) => {
  const mobile = String(req.body.mobile || '');
  const saved = otps.get(mobile);
  if (!saved || Date.now() - saved.at > 300000 || ++saved.tries > 5) return res.status(400).json({ message: 'OTP expired, request a new one' });
  if (saved.otp !== String(req.body.otp)) return res.status(400).json({ message: 'Wrong OTP' });
  otps.delete(mobile);
  res.json({ token: jwt.sign({ mobile }, JWT_SECRET, { expiresIn: '1h' }) });
});

const Application = mongoose.model('Application', new mongoose.Schema({
  appNo: { type: String, unique: true },
  mobile: { type: String, unique: true },
  data: Object, files: Object,
  status: { type: String, default: 'Submitted' },
}, { timestamps: true }));

const FIELDS = ["fullName", "dob", "gender", "email", "permanentAddress", "presentAddress", "state", "district", "taluk", "village", "pin", "qualification", "institution", "passYear", "marks", "failed", "employment", "occupation", "income", "training", "prefDistrict", "prefTaluk", "prefCentre", "prefCourse", "medium", "timing", "mode"];
const DOCS = ["photo", "identity", "education", "address", "caste", "incomeCert", "disability"];
const REQUIRED = ["fullName", "dob", "gender", "permanentAddress", "presentAddress", "state", "district", "taluk", "village", "pin", "qualification", "institution", "passYear", "marks", "failed", "employment", "training", "prefDistrict", "prefTaluk", "medium", "timing", "mode", "photo", "identity", "education", "address"];

// documents are kept in MongoDB (GridFS) so they survive restarts on Render
const bucket = () => new mongoose.mongo.GridFSBucket(mongoose.connection.db, { bucketName: 'documents' });
const saveFile = file => new Promise((resolve, reject) => {
  const stream = bucket().openUploadStream(file.originalname, { metadata: { type: file.mimetype } });
  stream.on('finish', () => resolve(String(stream.id))).on('error', reject).end(file.buffer);
});
const readFile = async id => Buffer.concat(await bucket().openDownloadStream(new mongoose.Types.ObjectId(id)).toArray());
const removeFile = id => bucket().delete(new mongoose.Types.ObjectId(id)).catch(() => {});
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, ['image/jpeg', 'image/png', 'application/pdf'].includes(file.mimetype)),
}).fields(DOCS.map(name => ({ name, maxCount: 1 })));

function auth(req, res, next) {
  try {
    req.user = jwt.verify((req.headers.authorization || '').split(' ')[1], JWT_SECRET);
    if (!req.user.mobile) throw new Error();
    next();
  } catch {
    res.status(401).json({ message: 'Please verify your mobile number again' });
  }
}

app.post('/api/applications', auth, (req, res) => {
  upload(req, res, async err => {
    const uploaded = Object.values(req.files || {}).flat();
    const fail = (code, message) => {
      res.status(code).json({ message });
    };
    if (err) return fail(400, 'Each file must be 2 MB or smaller');
    const body = req.body || {};
    const missing = REQUIRED.filter(k => DOCS.includes(k) ? !req.files?.[k] : !String(body[k] || '').trim());
    if (missing.length || body.agree !== 'yes') return fail(400, 'Missing: ' + (missing.join(', ') || 'declaration'));
    if (!/^\d{6}$/.test(body.pin)) return fail(400, 'PIN code must be 6 digits');
    const saved = [];
    try {
      if (await Application.exists({ mobile: req.user.mobile })) return fail(409, 'An application already exists for this number');
      for (const f of uploaded) saved.push([f.fieldname, await saveFile(f)]);
      const appNo = `YSK-${new Date().getFullYear()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      await Application.create({
        appNo, mobile: req.user.mobile,
        data: Object.fromEntries(FIELDS.map(k => [k, String(body[k] || '')])),
        files: Object.fromEntries(saved),
      });
      res.status(201).json({ appNo });
    } catch (e) {
      await Promise.all(saved.map(([, id]) => removeFile(id)));
      fail(e.code === 11000 ? 409 : 500, e.code === 11000 ? 'An application already exists for this number' : 'Could not save the application');
    }
  });
});

app.get('/api/applications/me', auth, async (req, res) => {
  try {
    const a = await Application.findOne({ mobile: req.user.mobile }).lean();
    if (!a) return res.status(404).json({ message: 'No application found' });
    res.json({ appNo: a.appNo, status: a.status, data: a.data, documents: Object.keys(a.files || {}) });
  } catch {
    res.status(500).json({ message: 'Could not load the application' });
  }
});

app.get('/api/applications/me/files/:key', auth, async (req, res) => {
  try {
    const a = await Application.findOne({ mobile: req.user.mobile }).lean();
    if (!DOCS.includes(req.params.key) || !a?.files?.[req.params.key]) return res.sendStatus(404);
    const buf = await readFile(a.files[req.params.key]);
    const type = buf[0] === 0xff ? 'image/jpeg' : buf[0] === 0x89 ? 'image/png' : 'application/pdf';
    res.set('Content-Disposition', 'attachment').type(type).send(buf);
  } catch {
    res.sendStatus(500);
  }
});

const Audit = mongoose.model('Audit', new mongoose.Schema({ user: String, action: String, target: String }, { timestamps: true }));
const hash = s => crypto.createHash('sha256').update(String(s || '')).digest();
const same = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));
const attempts = new Map();

app.post('/api/admin/login', (req, res) => {
  const { ADMIN_USER, ADMIN_PASSWORD } = process.env;
  if (!ADMIN_USER || (ADMIN_PASSWORD || '').length < 12) return res.status(503).json({ message: 'Set ADMIN_USER and a 12+ character ADMIN_PASSWORD in .env' });
  const a = attempts.get(req.ip);
  const recent = a && Date.now() - a.at < 900000 ? a : { n: 0, at: Date.now() };
  if (recent.n >= 5) return res.status(429).json({ message: 'Too many attempts, try after 15 minutes' });
  if (!same(req.body.user, ADMIN_USER) || !same(req.body.password, ADMIN_PASSWORD)) {
    attempts.set(req.ip, { n: recent.n + 1, at: recent.at });
    return res.status(401).json({ message: 'Wrong username or password' });
  }
  attempts.delete(req.ip);
  res.json({ token: jwt.sign({ user: ADMIN_USER, role: 'admin' }, JWT_SECRET, { expiresIn: '2h' }) });
});

const admin = express.Router();
admin.use((req, res, next) => {
  try {
    req.admin = jwt.verify((req.headers.authorization || '').split(' ')[1], JWT_SECRET);
    if (req.admin.role !== 'admin') throw new Error();
    next();
  } catch {
    res.status(401).json({ message: 'Please log in again' });
  }
});
const handle = fn => async (req, res) => {
  try { await fn(req, res); } catch { res.status(400).json({ message: 'Request failed' }); }
};
const log = (req, action, target) => Audit.create({ user: req.admin.user, action, target: String(target) });
const count = field => Application.aggregate([{ $group: { _id: field, count: { $sum: 1 } } }]);

admin.get('/applications', handle(async (req, res) => {
  const filter = req.query.status ? { status: String(req.query.status) } : {};
  const [total, byStatus, byDistrict, items] = await Promise.all([
    Application.countDocuments(), count('$status'), count('$data.district'),
    Application.find(filter).sort({ createdAt: -1 }).limit(100),
  ]);
  res.json({ total, byStatus, byDistrict, items });
}));
admin.patch('/applications/:id', handle(async (req, res) => {
  const allowed = ['Submitted','Under Verification','Documents Required','Approved','Rejected','Waitlisted','Training Allocated','Training In Progress','Completed'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ message: 'Unknown status' });
  await Application.findByIdAndUpdate(req.params.id, { status: req.body.status });
  await log(req, 'status: ' + req.body.status, req.params.id);
  res.json({ ok: true });
}));
admin.get('/applications/:id/files/:key', handle(async (req, res) => {
  const a = await Application.findById(req.params.id).lean();
  if (!DOCS.includes(req.params.key) || !a?.files?.[req.params.key]) return res.status(404).json({ message: 'Not found' });
  const buf = await readFile(a.files[req.params.key]);
  const type = buf[0] === 0xff ? 'image/jpeg' : buf[0] === 0x89 ? 'image/png' : 'application/pdf';
  await log(req, 'viewed ' + req.params.key, req.params.id);
  res.set('Content-Disposition', 'attachment').type(type).send(buf);
}));

for (const [path, Model] of [['courses', Course], ['notices', Notice]]) {
  admin.get('/' + path, handle(async (req, res) => res.json(await Model.find().sort({ createdAt: -1 }))));
  admin.post('/' + path, handle(async (req, res) => {
    const doc = await Model.create(req.body);
    await log(req, 'created ' + path, doc.id);
    res.status(201).json(doc);
  }));
}
admin.put('/courses/:id', handle(async (req, res) => {
  await Course.findByIdAndUpdate(req.params.id, req.body, { runValidators: true });
  await log(req, 'updated course', req.params.id);
  res.json({ ok: true });
}));
admin.patch('/notices/:id', handle(async (req, res) => {
  await Notice.findByIdAndUpdate(req.params.id, { active: req.body.active === true });
  await log(req, 'updated notice', req.params.id);
  res.json({ ok: true });
}));
app.use('/api/admin', admin);

// Typing suggestions from Google Input Tools (unofficial service, sends the typed word to Google)
app.post('/api/suggest', auth, async (req, res) => {
  const word = String(req.body.word || '');
  const itc = { kn: 'kn-t-i0-und', hi: 'hi-t-i0-und' }[req.body.lang];
  if (!itc || !/^[A-Za-z]{1,40}$/.test(word)) return res.json({ list: [] });
  try {
    const r = await fetch(`https://inputtools.google.com/request?text=${word}&itc=${itc}&num=5`, { signal: AbortSignal.timeout(3000) });
    const data = await r.json();
    res.json({ list: data[0] === 'SUCCESS' ? data[1][0][1] : [] });
  } catch {
    res.json({ list: [] });
  }
});

mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/ysk')
  .then(() => { console.log('MongoDB connected'); return seedSamples(); })
  .catch(err => console.error('MongoDB error:', err.message));

app.get('/api/health', (req, res) =>
  res.json({ ok: true, database: mongoose.connection.readyState === 1 }));

app.get('/api/notices', async (req, res) => {
  try {
    res.json(await Notice.find({ active: true }).sort({ createdAt: -1 }).limit(5));
  } catch {
    res.status(500).json({ message: 'Could not load notices' });
  }
});

const port = process.env.PORT || 5000;
app.listen(port, () => console.log(`API on http://localhost:${port}`));
