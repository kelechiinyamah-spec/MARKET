require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fetch = (...args) => import('node-fetch').then(({default: fetch}) => fetch(...args));

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const initDB = async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, email VARCHAR(255) UNIQUE NOT NULL, is_paid BOOLEAN DEFAULT false);
  CREATE TABLE IF NOT EXISTS otp_codes (id SERIAL PRIMARY KEY, email VARCHAR(255) NOT NULL, code VARCHAR(6) NOT NULL, expires_at TIMESTAMP NOT NULL);`);
};

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST, port: parseInt(process.env.SMTP_PORT),
  secure: process.env.SMTP_PORT === '465', auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
});

app.use('/api', rateLimit({ windowMs: 15*60*1000, max: 50 }));
const TRIAL_EXPIRY = new Date('2026-06-01T00:00:00Z');
app.use('/api', (req, res, next) => req.path.startsWith('/auth') || req.path.startsWith('/payments/webhook') ? next() : new Date() > TRIAL_EXPIRY ? res.status(403).json({error:'Trial expired'}) : next());

app.post('/api/auth/request-otp', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });
  const code = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = new Date(Date.now() + 600000);
  try {
    await pool.query('DELETE FROM otp_codes WHERE email = $1', [email]);
    await pool.query('INSERT INTO otp_codes (email, code, expires_at) VALUES ($1, $2, $3)', [email, code, expiresAt]);
    await transporter.sendMail({ from: `"BizPilot" <${process.env.SMTP_USER}>`, to: email, subject: 'OTP', text: `Your code: ${code}` });
    res.json({ message: 'OTP sent' });
  } catch (e) { res.status(500).json({ error: 'Failed' }); }
});

app.post('/api/auth/verify-otp', async (req, res) => {
  const { email, code } = req.body;
  try {
    const r = await pool.query('SELECT * FROM otp_codes WHERE email=$1 AND code=$2 AND expires_at>NOW() LIMIT 1', [email, code]);
    if (!r.rows.length) return res.status(401).json({ error: 'Invalid OTP' });
    await pool.query('DELETE FROM otp_codes WHERE email=$1', [email]);
    let u = await pool.query('SELECT id, email, is_paid FROM users WHERE email=$1', [email]);
    if (!u.rows.length) u = await pool.query('INSERT INTO users (email) VALUES ($1) RETURNING id, email, is_paid', [email]);
    const token = jwt.sign({ userId: u.rows[0].id, email: u.rows[0].email }, process.env.JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: u.rows[0], trialExpiry: TRIAL_EXPIRY.toISOString() });
  } catch (e) { res.status(500).json({ error: 'Verify failed' }); }
});

app.post('/api/payments/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const crypto = require('crypto');
  const sig = req.headers['x-paystack-signature'];
  const expected = crypto.createHmac('sha512', process.env.PAYSTACK_SECRET_KEY).update(req.body.toString()).digest('hex');
  if (sig !== expected) return res.status(400).send('Invalid');
  const event = JSON.parse(req.body.toString());
  if (event.event === 'charge.success') await pool.query('UPDATE users SET is_paid=true WHERE email=$1', [event.data.customer.email]);
  res.sendStatus(200);
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// SERVE FRONTEND INLINE
app.get('*', (req, res) => res.send(`<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BizPilot Travel</title><style>:root{--bg:#0b1120;--card:#111827;--txt:#f3f4f6;--mut:#9ca3af;--pri:#0ea5e9;--brd:#1f2937}*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,sans-serif}body{background:var(--bg);color:var(--txt);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}.c{width:100%;max-width:420px;background:var(--card);border-radius:16px;padding:24px;border:1px solid var(--brd)}h1{font-size:1.5rem;margin-bottom:6px;color:var(--pri)}p{color:var(--mut);font-size:.85rem;margin-bottom:20px}input,button{width:100%;padding:14px;margin:8px 0;background:#0f172a;border:1px solid var(--brd);color:#fff;border-radius:10px;font-size:1rem;outline:none}input:focus{border-color:var(--pri)}button{background:var(--pri);cursor:pointer;font-weight:600}button:hover{opacity:.9}button:disabled{background:#4b5563;cursor:not-allowed}.s{text-align:center;margin-top:12px;font-size:.85rem;color:var(--mut);min-height:20px}.b{display:inline-block;padding:6px 12px;border-radius:20px;font-size:.8rem;font-weight:600;margin-top:10px;background:#10b98120;color:#34d399;border:1px solid #10b98140}.b.exp{background:#ef444420;color:#f87171;border-color:#ef444440}.h{display:none!important}.o{background:#1e293b;padding:12px;border-radius:8px;text-align:center;margin:10px 0;font-family:monospace;font-size:1.2rem;letter-spacing:4px;color:#fbbf24;border:1px dashed #fbbf2450}.pay{background:#2563eb;margin-top:16px}.out{background:transparent;border:1px solid var(--brd);color:var(--mut);margin-top:20px}</style></head><body><div class="c"><div id="login"><h1>🌍 BizPilot Travel</h1><p>Free trial until June 1, 2026.</p><input id="email" type="email" placeholder="Enter email"><button id="sendBtn" onclick="reqOTP()">Send Code</button><div id="logS" class="s"></div></div><div id="otpV" class="h"><h1>🔐 Enter Code</h1><p>Check your email. Expires in 10 mins.</p><input id="otpIn" type="text" placeholder="6 digits" maxlength="6" inputmode="numeric"><button id="verBtn" onclick="verOTP()">Verify</button><div id="otpS" class="s"></div><button class="out" onclick="back()">← Back</button></div><div id="dash" class="h"><h1>🚀 Welcome</h1><p id="uEmail"></p><div id="badge" class="b">✅ Trial Active</div><p style="margin:16px 0 10px">Expires: <strong>June 1, 2026</strong></p><button class="pay" onclick="pay()">💳 Upgrade</button><button class="out" onclick="logout()">🔒 Sign Out</button></div><footer style="text-align:center;margin-top:24px;font-size:.75rem;color:#4b5563">© BizPilot • Live on Railway</footer></div><script src="https://js.paystack.co/v2/inline.js"></script><script>const SK='bizpilot_session',PK='bizpilot_paid';let otp=null,ses=JSON.parse(localStorage.getItem(SK)||'null');window.onload=()=>ses?.token?loadDash(ses.email):show('login');function show(v){['login','otpV','dash'].forEach(x=>document.getElementById(x).classList.add('h'));document.getElementById(v).classList.remove('h')}async function reqOTP(){const e=document.getElementById('email').value.trim();if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(e))return st('logS','❌ Valid email','#ef4444');document.getElementById('sendBtn').disabled=true;document.getElementById('sendBtn').textContent='⏳ Sending...';try{const r=await fetch('/api/auth/request-otp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e})});const d=await r.json();if(r.ok){show('otpV');st('otpS','✅ Sent to '+e)}else st('logS','❌ '+d.error,'#ef4444')}catch(e){st('logS','❌ Network','#ef4444')}document.getElementById('sendBtn').disabled=false;document.getElementById('sendBtn').textContent='Send Code'}async function verOTP(){const c=document.getElementById('otpIn').value.trim(),e=document.getElementById('email').value.trim();if(c.length!==6)return st('otpS','❌ 6 digits','#ef4444');document.getElementById('verBtn').disabled=true;document.getElementById('verBtn').textContent='⏳';try{const r=await fetch('/api/auth/verify-otp',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e,code:c})});const d=await r.json();if(r.ok){localStorage.setItem(SK,JSON.stringify({email:e,token:d.token}));loadDash(e)}else st('otpS','❌ '+d.error,'#ef4444')}catch(e){st('otpS','❌ Network','#ef4444')}document.getElementById('verBtn').disabled=false;document.getElementById('verBtn').textContent='Verify'}function loadDash(e){document.getElementById('uEmail').textContent=e;const n=new Date(),ex=new Date('2026-06-01T00:00:00Z'),b=document.getElementById('badge'),paid=localStorage.getItem(PK)==='true';if(n>=ex&&!paid){b.textContent='❌ Trial Expired';b.classList.add('exp');document.querySelector('.pay').textContent='💳 Unlock Full Access'}else{b.textContent=paid?'✅ Paid & Active':'✅ Trial Active';b.classList.remove('exp')}show('dash')}function pay(){const pk='pk_live_REPLACE_WITH_YOUR_KEY';if(pk.includes('REPLACE'))return alert('⚠️ Add PAYSTACK_PUBLIC_KEY to Railway env vars');const handler=PaystackPop.setup({key:pk,email:document.getElementById('uEmail').textContent||document.getElementById('email').value.trim(),amount:500000,currency:'NGN',ref:'BP_'+Date.now(),callback:()=>{localStorage.setItem(PK,'true');alert('✅ Paid!');loadDash(document.getElementById('uEmail').textContent)},onClose:()=>alert('Closed')});handler.openIframe()}function logout(){localStorage.removeItem(SK);localStorage.removeItem(PK);document.getElementById('email').value='';document.getElementById('otpIn').value='';show('login');st('logS','')}function back(){show('login');st('logS','')}function st(id,msg,col){const el=document.getElementById(id);el.textContent=msg;el.style.color=col||'#9ca3af'}</script></body></html>`));

initDB().then(() => app.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('🚀 Live'))).catch(e => { console.error(e); process.exit(1); });

{"dependencies":{"express":"*","pg":"*","jsonwebtoken":"*","nodemailer":"*","cors":"*","helmet":"*","express-rate-limit":"*
","dotenv":"*","node-fetch":"*"},"scripts":{"start":"node server.js"}}

{"build":{"builder":"NIXPACKS"},"deploy":{"startCommand":"npm start"}}
