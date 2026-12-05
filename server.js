
const express = require('express');
const http = require('http');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

const app = express();
const server = http.createServer(app);
const PORT = process.env.PORT || 3000;

const dataDir = path.join(__dirname, 'data');
const usersFile = path.join(dataDir, 'users.json');
const secretFile = path.join(dataDir, '.session-secret');

if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
if (!fs.existsSync(usersFile)) fs.writeFileSync(usersFile, '[]');

let secret;
if (fs.existsSync(secretFile)) {
  secret = fs.readFileSync(secretFile, 'utf8').trim();
} else {
  secret = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(secretFile, secret, { mode: 0o600 });
}
try { fs.chmodSync(secretFile, 0o600); } catch {}

function readUsers() {
  return JSON.parse(fs.readFileSync(usersFile, 'utf8'));
}

function saveUsers(users) {
  const temp = usersFile + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(users, null, 2), { mode: 0o600 });
  fs.renameSync(temp, usersFile);
  try { fs.chmodSync(usersFile, 0o600); } catch {}
}

// ترحيل الحسابات القديمة مع الاحتفاظ بها
{
  const users = readUsers();
  let changed = false;

  for (const u of users) {
    if (!u.id) { u.id = crypto.randomUUID(); changed = true; }
    if (!u.role) { u.role = 'member'; changed = true; }
    if (!u.status) { u.status = 'approved'; changed = true; }
    if (u.team === undefined) { u.team = null; changed = true; }
  }

  if (changed) saveUsers(users);
}

function publicUser(u) {
  return {
    id: u.id,
    username: u.username,
    role: u.role,
    team: u.team,
    status: u.status,
    pendingTeam: u.pendingTeam || null
  };
}

app.use(express.json({ limit: '10kb' }));

app.use(session({
  name: 'battle.sid',
  secret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: false,
    maxAge: 24 * 60 * 60 * 1000
  }
}));

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: 'سجل الدخول أولاً' });
  }

  const user = readUsers().find(u => u.id === req.session.user.id);
  if (!user) {
    return res.status(401).json({ error: 'الحساب غير موجود' });
  }

  req.currentUser = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.currentUser.role !== 'admin') {
    return res.status(403).json({ error: 'هذه صلاحية المدير العام فقط' });
  }
  next();
}

function requireTeamMember(req, res, next) {
  if (req.currentUser.status !== 'approved' || !req.currentUser.team) {
    return res.status(403).json({ error: 'طلب انضمامك لم تتم الموافقة عليه بعد' });
  }
  next();
}

function requireModerator(req, res, next) {
  if (!['admin', 'moderator'].includes(req.currentUser.role)) {
    return res.status(403).json({ error: 'صلاحية المشرف مطلوبة' });
  }
  next();
}

// إنشاء المدير العام من Termux فقط
async function createAdmin() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  const ask = q => new Promise(resolve => rl.question(q, resolve));

  try {
    const users = readUsers();

    if (users.some(u => u.role === 'admin')) {
      console.log('يوجد مدير عام بالفعل.');
      return;
    }

    const username = (await ask('اسم المدير: ')).trim();
    const password = await ask('كلمة مرور قوية (12 حرفًا على الأقل): ');

    if (!/^[\p{L}\p{N}_]{3,20}$/u.test(username)) {
      console.log('اسم المستخدم غير صالح.');
      return;
    }

    if (password.length < 12 || password.length > 72) {
      console.log('كلمة المرور يجب أن تكون من 12 إلى 72 حرفًا.');
      return;
    }

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
      console.log('اسم المستخدم مستخدم بالفعل.');
      return;
    }

    users.push({
      id: crypto.randomUUID(),
      username,
      passwordHash: await bcrypt.hash(password, 12),
      role: 'admin',
      team: null,
      status: 'approved',
      createdAt: new Date().toISOString()
    });

    saveUsers(users);
    console.log('تم إنشاء المدير العام.');
  } finally {
    rl.close();
  }
}

if (process.argv.includes('--create-admin')) {
  createAdmin().then(() => process.exit(0)).catch(err => {
    console.error(err);
    process.exit(1);
  });
} else {

// التسجيل: الحساب ينتظر موافقة مشرف الفريق
app.post('/api/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const team = req.body.team;

    if (!/^[\p{L}\p{N}_]{3,20}$/u.test(username)) {
      return res.status(400).json({ error: 'اسم المستخدم من 3 إلى 20 حرفًا أو رقمًا' });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 8 أحرف على الأقل' });
    }

    if (!['boys', 'girls'].includes(team)) {
      return res.status(400).json({ error: 'اختيار الفريق غير صحيح' });
    }

    const users = readUsers();

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
      return res.status(409).json({ error: 'اسم المستخدم مستخدم بالفعل' });
    }

    const user = {
      id: crypto.randomUUID(),
      username,
      passwordHash: await bcrypt.hash(password, 12),
      role: 'member',
      team: null,
      pendingTeam: team,
      status: 'pending',
      createdAt: new Date().toISOString()
    };

    users.push(user);
    saveUsers(users);

    res.status(201).json({
      message: 'تم إنشاء الحساب. طلبك ينتظر موافقة مشرف الفريق.',
      user: publicUser(user)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في التسجيل' });
  }
});

// تسجيل الدخول
app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const users = readUsers();

    const user = users.find(
      u => u.username.toLowerCase() === username.toLowerCase()
    );

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'تعذر إنشاء الجلسة' });

      req.session.user = publicUser(user);
      res.json({ message: 'تم تسجيل الدخول', user: publicUser(user) });
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في تسجيل الدخول' });
  }
});

app.get('/api/me', requireLogin, (req, res) => {
  res.json({ user: publicUser(req.currentUser) });
});

app.post('/api/logout', requireLogin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('battle.sid');
    res.json({ message: 'تم تسجيل الخروج' });
  });
});

// عرض الحسابات الآمنة للمدير العام فقط
app.get('/api/admin/users', requireLogin, requireAdmin, (req, res) => {
  const users = readUsers().map(publicUser);
  res.json({ users });
});

// المدير يعين مشرفًا لفريق
app.post('/api/admin/moderators', requireLogin, requireAdmin, (req, res) => {
  const { username, team } = req.body;

  if (!['boys', 'girls'].includes(team)) {
    return res.status(400).json({ error: 'الفريق غير صحيح' });
  }

  const users = readUsers();
  const target = users.find(
    u => u.username.toLowerCase() === String(username || '').trim().toLowerCase()
  );

  if (!target) return res.status(404).json({ error: 'الحساب غير موجود' });
  if (target.status !== 'approved') {
    return res.status(400).json({ error: 'الحساب غير معتمد بعد' });
  }

  target.role = 'moderator';
  target.team = team;
  target.pendingTeam = null;
  saveUsers(users);

  res.json({ message: 'تم تعيين مشرف الفريق', user: publicUser(target) });
});

// عرض طلبات فريق المشرف فقط
app.get('/api/moderation/requests', requireLogin, requireModerator, (req, res) => {
  const team = req.currentUser.role === 'admin'
    ? req.query.team
    : req.currentUser.team;

  if (!['boys', 'girls'].includes(team)) {
    return res.status(400).json({ error: 'حدد فريقًا صحيحًا' });
  }

  if (req.currentUser.role !== 'admin' && team !== req.currentUser.team) {
    return res.status(403).json({ error: 'لا يمكنك مراجعة طلبات الفريق الآخر' });
  }

  const requests = readUsers()
    .filter(u => u.status === 'pending' && u.pendingTeam === team)
    .map(u => ({ id: u.id, username: u.username, createdAt: u.createdAt }));

  res.json({ requests });
});

// قبول طلب
app.post('/api/moderation/requests/:id/approve', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending') {
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });
  }

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team) {
    return res.status(403).json({ error: 'لا يمكنك قبول طلب الفريق الآخر' });
  }

  target.team = target.pendingTeam;
  target.pendingTeam = null;
  target.status = 'approved';
  saveUsers(users);

  res.json({ message: 'تم قبول العضو', user: publicUser(target) });
});

// رفض طلب
app.post('/api/moderation/requests/:id/reject', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending') {
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });
  }

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team) {
    return res.status(403).json({ error: 'لا يمكنك رفض طلب الفريق الآخر' });
  }

  target.status = 'rejected';
  target.pendingTeam = null;
  saveUsers(users);

  res.json({ message: 'تم رفض الطلب' });
});

// طرد عضو من الفريق
app.post('/api/moderation/members/:id/kick', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'approved') {
    return res.status(404).json({ error: 'العضو غير موجود' });
  }

  if (target.role === 'admin' || target.role === 'moderator') {
    return res.status(403).json({ error: 'لا يمكن طرد مدير أو مشرف بهذه الصلاحية' });
  }

  if (req.currentUser.role !== 'admin' &&
      target.team !== req.currentUser.team) {
    return res.status(403).json({ error: 'يمكنك طرد أعضاء فريقك فقط' });
  }

  target.status = 'kicked';
  target.team = null;
  target.pendingTeam = null;
  saveUsers(users);

  res.json({ message: 'تم طرد العضو' });
});


// تخزين دردشة الفريق والتحديات
const messagesFile = path.join(dataDir, 'messages.json');
if (!fs.existsSync(messagesFile)) {
  fs.writeFileSync(messagesFile, JSON.stringify({ chat: { boys: [], girls: [] }, challenges: [] }, null, 2), { mode: 0o600 });
}
function readMessages() {
  try { return JSON.parse(fs.readFileSync(messagesFile, 'utf8')); }
  catch { return { chat: { boys: [], girls: [] }, challenges: [] }; }
}
function saveMessages(data) {
  const temp = messagesFile + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(temp, messagesFile);
  try { fs.chmodSync(messagesFile, 0o600); } catch {}
}
function requireApprovedTeam(req, res, next) {
  if (req.currentUser.role === 'admin') return next();
  if (req.currentUser.status !== 'approved' || !['boys', 'girls'].includes(req.currentUser.team)) {
    return res.status(403).json({ error: 'يجب أن تكون عضوًا معتمدًا في فريق' });
  }
  next();
}

// قراءة دردشة الفريق فقط
app.get('/api/chat', requireLogin, requireApprovedTeam, (req, res) => {
  const team = req.currentUser.role === 'admin' ? req.query.team : req.currentUser.team;
  if (!['boys', 'girls'].includes(team)) return res.status(400).json({ error: 'اختر فريقًا صحيحًا' });
  const data = readMessages();
  res.json({ messages: (data.chat[team] || []).slice(-100) });
});

// إرسال رسالة داخل الفريق
app.post('/api/chat', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text || text.length > 500) return res.status(400).json({ error: 'الرسالة مطلوبة وبحد أقصى 500 حرف' });
  const team = req.currentUser.role === 'admin' ? req.body.team : req.currentUser.team;
  if (!['boys', 'girls'].includes(team)) return res.status(400).json({ error: 'اختر فريقًا صحيحًا' });
  const data = readMessages();
  const list = data.chat[team] || [];
  list.push({ id: crypto.randomUUID(), username: req.currentUser.username, text, createdAt: new Date().toISOString() });
  data.chat[team] = list.slice(-500);
  saveMessages(data);
  res.status(201).json({ message: 'تم إرسال الرسالة' });
});

// عرض تحديات الفريق الواردة والصادرة
app.get('/api/challenges', requireLogin, requireApprovedTeam, (req, res) => {
  const data = readMessages();
  const team = req.currentUser.team;
  res.json({ challenges: data.challenges.filter(x => x.to === team || x.from === team).slice(-100) });
});

// إرسال تحدٍ للفريق المنافس
app.post('/api/challenges', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text || text.length > 500) return res.status(400).json({ error: 'اكتب التحدي بحد أقصى 500 حرف' });
  const from = req.currentUser.team;
  const to = from === 'boys' ? 'girls' : 'boys';
  const data = readMessages();
  const challenge = {
    id: crypto.randomUUID(), from, to, text,
    sender: req.currentUser.username,
    createdAt: new Date().toISOString(),
    answer: null, answeredBy: null, answeredAt: null
  };
  data.challenges.push(challenge);
  data.challenges = data.challenges.slice(-500);
  saveMessages(data);
  res.status(201).json({ message: 'وصل التحدي للفريق المنافس', challenge });
});

// رد جماعي من الفريق المستهدف
app.post('/api/challenges/:id/answer', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text || text.length > 500) return res.status(400).json({ error: 'اكتبوا إجابة بحد أقصى 500 حرف' });
  const data = readMessages();
  const item = data.challenges.find(x => x.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'التحدي غير موجود' });
  if (item.to !== req.currentUser.team) return res.status(403).json({ error: 'هذا التحدي ليس لفريقك' });
  if (item.answer) return res.status(409).json({ error: 'تم الرد على هذا التحدي بالفعل' });
  item.answer = text;
  item.answeredBy = req.currentUser.username;
  item.answeredAt = new Date().toISOString();
  saveMessages(data);
  res.json({ message: 'تم إرسال إجابة الفريق' });
});

// نقطة اختبار لمعرفة حالة السيرفر
app.get('/health', (req, res) => {
  res.json({ status: 'online', project: 'BATTLE ARENA PRO' });
});

app.use(express.static(__dirname));

server.listen(PORT, '0.0.0.0', () => {
  console.log('BATTLE ARENA PRO SERVER RUNNING');
  console.log('http://localhost:' + PORT);
});

}

