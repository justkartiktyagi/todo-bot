import express from 'express';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import { readFileSync } from 'node:fs';

const env = process.env;
const db = createClient(env.SUPABASE_URL, env.SUPABASE_SECRET_KEY);
const page = readFileSync(new URL('./public/index.html', import.meta.url), 'utf8');
app.get('/', (req, res) => res.type('html').send(page));
const app = express();
app.use(express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } }));
app.use(express.static('public'));

// ---------- helpers ----------
const must = ({ data, error }) => { if (error) throw error; return data; };
const hmac = (v, key) => crypto.createHmac('sha256', key).update(v).digest('hex');
const safeEqual = (a, b) =>
  a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const hashPass = (p, salt = crypto.randomBytes(16).toString('hex')) =>
  `${salt}:${crypto.scryptSync(p, salt, 32).toString('hex')}`;

const pending = async (userId) => must(await db.from('tasks').select('id,title')
  .eq('user_id', userId).eq('done', false).order('id'));
const listText = (tasks) => tasks.length
  ? tasks.map((t, i) => `${i + 1}. ${t.title}`).join('\n') + '\n\nReply "done 1" when you finish one.'
  : 'Nothing pending. Nice work!';

async function sendWhatsApp(to, body) {
  const r = await fetch(`https://graph.facebook.com/${env.GRAPH_VERSION}/${env.WA_PHONE_ID}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.WA_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ messaging_product: 'whatsapp', to, type: 'text', text: { body } })
  });
  if (!r.ok) console.error('WhatsApp send failed', await r.text());
  return r.ok;
}

// ---------- login ----------
function setSession(res, id) {
  const secure = env.VERCEL ? '; Secure' : '';
  res.setHeader('Set-Cookie',
    `s=${id}.${hmac(id, env.SESSION_SECRET)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`);
}
function auth(req, res, next) {
  const [, id, sig] = req.headers.cookie?.match(/(?:^|; )s=([^.;]+)\.([a-f0-9]+)/) || [];
  if (!id || !safeEqual(sig, hmac(id, env.SESSION_SECRET))) return res.status(401).json({ error: 'Please log in' });
  req.userId = id;
  next();
}

app.post('/api/signup', async (req, res) => {
  const { password = '', code } = req.body;
  const phone = String(req.body.phone || '').replace(/\D/g, '');
  if (code !== env.SIGNUP_CODE) return res.status(403).json({ error: 'Wrong invite code' });
  if (phone.length < 11 || password.length < 6)
    return res.status(400).json({ error: 'Use country code (91...) and a 6+ character password' });
  const { data, error } = await db.from('users')
    .insert({ phone, pass_hash: hashPass(password) }).select('id').single();
  if (error) return res.status(400).json({ error: 'Could not sign up. Is this number already used?' });
  setSession(res, data.id);
  res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const phone = String(req.body.phone || '').replace(/\D/g, '');
  const user = must(await db.from('users').select('*').eq('phone', phone).maybeSingle());
  const ok = user && safeEqual(hashPass(String(req.body.password || ''), user.pass_hash.split(':')[0]), user.pass_hash);
  if (!ok) return res.status(401).json({ error: 'Wrong number or password' });
  setSession(res, user.id);
  res.json({ ok: true });
});

// ---------- tasks ----------
app.get('/api/tasks', auth, async (req, res) => res.json(await pending(req.userId)));
app.post('/api/tasks', auth, async (req, res) => {
  const title = String(req.body.title || '').trim().slice(0, 200);
  if (title) must(await db.from('tasks').insert({ user_id: req.userId, title }));
  res.json({ ok: true });
});
app.post('/api/tasks/:id/done', auth, async (req, res) => {
  must(await db.from('tasks').update({ done: true }).eq('id', req.params.id).eq('user_id', req.userId));
  res.json({ ok: true });
});

// ---------- WhatsApp ----------
async function askQwen(text, tasks) {
  if (!env.QWEN_API_KEY) return text;
  const r = await fetch('https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions', {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.QWEN_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: env.QWEN_MODEL,
      messages: [
        { role: 'system', content: `Turn the message (English or Hinglish) into exactly one command: "add <task>", "done <number>" or "list". Reply with the command only.\nPending tasks:\n${listText(tasks)}` },
        { role: 'user', content: text }
      ]
    })
  });
  if (!r.ok) return text;
  return (await r.json()).choices[0].message.content.trim();
}

async function handleMessage(user, text) {
  let tasks = await pending(user.id);
  let cmd = text.trim();
  if (!/^(add |done \d+$|list$|hi$)/i.test(cmd)) cmd = await askQwen(cmd, tasks);
  const add = cmd.match(/^add (.+)/i);
  const done = cmd.match(/^done (\d+)$/i);
  if (add) must(await db.from('tasks').insert({ user_id: user.id, title: add[1].slice(0, 200) }));
  else if (done) {
    const t = tasks[done[1] - 1];
    if (!t) return `No task number ${done[1]}.\n\n${listText(tasks)}`;
    must(await db.from('tasks').update({ done: true }).eq('id', t.id));
  } else if (!/^(list|hi)$/i.test(cmd)) return 'Try: add call mom, done 1, or list';
  tasks = await pending(user.id);
  return listText(tasks);
}

app.get('/api/webhook', (req, res) => {
  if (req.query['hub.verify_token'] === env.WA_VERIFY_TOKEN) return res.send(req.query['hub.challenge']);
  res.sendStatus(403);
});

app.post('/api/webhook', async (req, res) => {
  const expected = 'sha256=' + hmac(req.rawBody || '', env.WA_APP_SECRET);
  if (!safeEqual(req.get('x-hub-signature-256') || '', expected)) return res.sendStatus(401);
  const msg = req.body.entry?.[0]?.changes?.[0]?.value?.messages?.[0];
  if (msg?.type === 'text') {
    const user = must(await db.from('users').select('id').eq('phone', msg.from).maybeSingle());
    if (user) {
      must(await db.from('users').update({ last_inbound: new Date().toISOString() }).eq('id', user.id));
      await sendWhatsApp(msg.from, await handleMessage(user, msg.text.body));
    }
  }
  res.sendStatus(200);
});

// ---------- reminders (called by cron-job.org) ----------
app.get('/api/remind', async (req, res) => {
  if (req.get('authorization') !== `Bearer ${env.CRON_SECRET}`) return res.sendStatus(401);
  const since = new Date(Date.now() - 24 * 3600e3).toISOString();
  const users = must(await db.from('users').select('id,phone').gt('last_inbound', since));
  let sent = 0;
  for (const u of users) {
    const tasks = await pending(u.id);
    if (tasks.length && await sendWhatsApp(u.phone, `Still pending:\n${listText(tasks)}`)) sent++;
  }
  res.json({ sent });
});
app.get('/privacy', (req, res) => res.send(
  'This private to-do app stores your phone number and tasks only to send you reminders. ' +
  'Data is not sold or shared for marketing. To delete your data, contact kartik20tyagi05@gmail.com.'
));
if (!env.VERCEL) app.listen(3000, () => console.log('http://localhost:3000'));
export default app;