
// ===== BATTLE ARENA V2: RESTORED LEGACY FEATURES =====

function getMessages() {
  const data = readJSON(messagesFile);
  if (!data.chat) data.chat = { boys: [], girls: [] };
  if (!data.challenges) data.challenges = [];
  return data;
}

// التسجيل
app.post('/api/register', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const team = req.body.team;

    if (!/^[\p{L}\p{N}_]{3,20}$/u.test(username))
      return res.status(400).json({ error: 'اسم المستخدم من 3 إلى 20 حرفًا أو رقمًا' });

    if (password.length < 8 || password.length > 72)
      return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 8 أحرف على الأقل' });

    if (!['boys', 'girls'].includes(team))
      return res.status(400).json({ error: 'اختيار الفريق غير صحيح' });

    const users = readUsers();

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase()))
      return res.status(409).json({ error: 'اسم المستخدم مستخدم بالفعل' });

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
    saveJSON(usersFile, users);

    res.status(201).json({
      message: 'تم إنشاء الحساب. طلبك ينتظر موافقة مشرف الفريق.',
      user: publicUser(user)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في التسجيل' });
  }
});

// حسابات الإدارة
app.get('/api/admin/users', requireLogin, requireAdmin, (req, res) => {
  res.json({ users: readUsers().map(publicUser) });
});

// تعيين مشرف
app.post('/api/admin/moderators', requireLogin, requireAdmin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const team = req.body.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'الفريق غير صحيح' });

  const users = readUsers();
  const target = users.find(u =>
    u.username.toLowerCase() === username.toLowerCase()
  );

  if (!target) return res.status(404).json({ error: 'الحساب غير موجود' });
  if (target.status !== 'approved')
    return res.status(400).json({ error: 'الحساب غير معتمد بعد' });

  target.role = 'moderator';
  target.team = team;
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم تعيين مشرف الفريق', user: publicUser(target) });
});

// طلبات الانضمام
app.get('/api/moderation/requests', requireLogin, requireModerator, (req, res) => {
  const team = req.currentUser.role === 'admin'
    ? req.query.team
    : req.currentUser.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'حدد فريقًا صحيحًا' });

  if (req.currentUser.role !== 'admin' && team !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك مراجعة طلبات الفريق الآخر' });

  const requests = readUsers()
    .filter(u => u.status === 'pending' && u.pendingTeam === team)
    .map(u => ({ id: u.id, username: u.username, createdAt: u.createdAt }));

  res.json({ requests });
});

// قبول طلب
app.post('/api/moderation/requests/:id/approve', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending')
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك قبول طلب الفريق الآخر' });

  target.team = target.pendingTeam;
  target.pendingTeam = null;
  target.status = 'approved';
  saveJSON(usersFile, users);

  res.json({ message: 'تم قبول العضو', user: publicUser(target) });
});

// رفض طلب
app.post('/api/moderation/requests/:id/reject', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending')
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك رفض طلب الفريق الآخر' });

  target.status = 'rejected';
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم رفض الطلب' });
});

// طرد عضو
app.post('/api/moderation/members/:id/kick', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'approved')
    return res.status(404).json({ error: 'العضو غير موجود' });

  if (target.role === 'admin' || target.role === 'moderator')
    return res.status(403).json({ error: 'لا يمكن طرد مدير أو مشرف بهذه الصلاحية' });

  if (req.currentUser.role !== 'admin' &&
      target.team !== req.currentUser.team)
    return res.status(403).json({ error: 'يمكنك طرد أعضاء فريقك فقط' });

  target.status = 'kicked';
  target.team = null;
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم طرد العضو' });
});

// إرسال رسالة للفريق
app.post('/api/chat', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'الرسالة مطلوبة وبحد أقصى 500 حرف' });

  const team = req.currentUser.role === 'admin'
    ? req.body.team
    : req.currentUser.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'اختر فريقًا صحيحًا' });

  const data = getMessages();
  const message = {
    id: crypto.randomUUID(),
    username: req.currentUser.username,
    text,
    createdAt: new Date().toISOString()
  };

  data.chat[team] = [...(data.chat[team] || []), message].slice(-500);
  saveJSON(messagesFile, data);

  io.to(team).emit('chat:message', message);
  res.status(201).json({ message: 'تم إرسال الرسالة' });
});

// إرسال تحدٍ للفريق المنافس
app.post('/api/challenges', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'اكتب التحدي بحد أقصى 500 حرف' });

  const from = req.currentUser.team;
  if (!['boys', 'girls'].includes(from))
    return res.status(403).json({ error: 'يجب أن تكون عضوًا في فريق' });

  const to = from === 'boys' ? 'girls' : 'boys';
  const data = getMessages();

  const challenge = {
    id: crypto.randomUUID(),
    from, to, text,
    sender: req.currentUser.username,
    createdAt: new Date().toISOString(),
    answer: null,
    answeredBy: null,
    answeredAt: null
  };

  data.challenges.push(challenge);
  data.challenges = data.challenges.slice(-500);
  saveJSON(messagesFile, data);

  io.to(to).emit('challenge:new', challenge);
  res.status(201).json({ message: 'وصل التحدي للفريق المنافس', challenge });
});

// الرد على التحدي
app.post('/api/challenges/:id/answer', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'اكتبوا إجابة بحد أقصى 500 حرف' });

  const data = getMessages();
  const item = data.challenges.find(x => x.id === req.params.id);

  if (!item) return res.status(404).json({ error: 'التحدي غير موجود' });
  if (item.to !== req.currentUser.team)
    return res.status(403).json({ error: 'هذا التحدي ليس لفريقك' });
  if (item.answer)
    return res.status(409).json({ error: 'تم الرد على هذا التحدي بالفعل' });

  item.answer = text;
  item.answeredBy = req.currentUser.username;
  item.answeredAt = new Date().toISOString();
  saveJSON(messagesFile, data);

  io.to(item.from).emit('challenge:answered', item);
  res.json({ message: 'تم إرسال إجابة الفريق' });
});

// ===== END RESTORED FEATURES =====

