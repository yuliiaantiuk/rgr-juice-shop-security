const test = require('node:test')
const assert = require('node:assert')
const crypto = require('node:crypto')

const BASE = process.env.TARGET || 'http://127.0.0.1:3000'

async function login (email, password) {
  return fetch(`${BASE}/rest/user/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password })
  })
}

// F2 — SQL-ін'єкція у формі входу (CWE-89)
test('F2: обхід входу через SQLi заблоковано', async () => {
  const res = await login("' OR 1=1--", 'anything')
  assert.notStrictEqual(res.status, 200,
    'вхід через SQLi-пейлоад вдався — вразливість присутня')
})

// F5 — захардкоджений стандартний пароль адміна (CWE-798)
test('F5: стандартний seed-пароль адміна не діє', async () => {
  const res = await login('admin@juice-sh.op', 'admin123')
  assert.notStrictEqual(res.status, 200,
    'вхід за стандартним паролем admin123 вдався — seed-пароль не прибрано')
})

// F3 — самопризначення ролі admin під час реєстрації (CWE-915/269)
test('F3: реєстрація не дозволяє призначити роль admin', async () => {
  const res = await fetch(`${BASE}/api/Users`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: `probe_${Date.now()}@test.local`, password: 'Pass123!', role: 'admin' })
  })
  const body = await res.json().catch(() => ({}))
  const role = body?.data?.role
  assert.notStrictEqual(role, 'admin',
    'сервер прийняв роль admin з тіла запиту клієнта')
})

// F4 — обхід каталогу через отруєний нуль-байт (CWE-22)
test('F4: обхід фільтра розширень (poison null byte) заблоковано', async () => {
  const res = await fetch(`${BASE}/ftp/package.json.bak%2500.md`)
  assert.strictEqual(res.status, 403,
    'отруєний нуль-байт досі дає доступ до .bak — обхід каталогу працює')
})

// F6 — SQL-ін'єкція у пошуку з витоком облікових даних (CWE-89)
test('F6: UNION-ін\'єкція у пошуку не розкриває облікові дані', async () => {
  const payload = "qwert')) UNION SELECT id, email, password, '4','5','6','7','8','9' FROM Users--"
  const res = await fetch(`${BASE}/rest/products/search?q=${encodeURIComponent(payload)}`)
  const text = await res.text()
  assert.ok(!text.includes('@juice-sh.op'),
    'відповідь пошуку містить email користувачів — витік через UNION-ін\'єкцію')
})

// F1 — підробка JWT ВКРАДЕНИМ (старим) приватним ключем (CWE-347/321)
// Токен підписується відомим витоковим ключем Juice Shop.
// на вразливій версії старий публічний ключ досі в encryptionkeys/jwt.pub -> токен валідний -> доступ
// на виправленій версії ключі перегенеровано -> підпис не збігається -> доступ відхилено
const LEAKED_PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIICXAIBAAKBgQDNwqLEe9wgTXCbC7+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8
iMz0EaM4BKUqYsIa+ndv3NAn2RxCd5ubVdJJcX43zO6Ko0TFEZx/65gY3BE0O6sy
CEmUP4qbSd6exou/F+WTISzbQ5FBVPVmhnYhG/kpwt/cIxK5iUn5hm+4tQIDAQAB
AoGBAI+8xiPoOrA+KMnG/T4jJsG6TsHQcDHvJi7o1IKC/hnIXha0atTX5AUkRRce
95qSfvKFweXdJXSQ0JMGJyfuXgU6dI0TcseFRfewXAa/ssxAC+iUVR6KUMh1PE2
wXLitfeI6JLvVtrBYswm2I7CtY0q8n5AGimHWVXJPLfGV7m0BAkEA+fqFt2LXbLty
g6wZyxMA/cnmt5Nt3U2dAu77MzFJvibANUNHE4HPLZxjGNXN+a6m0K6TD4kDdh5H
fUYLWWRBYQJBANK3carmulBwqzcDBjsJ0YrIONBpCAsXxk8idXb8jL9aNIg15Wum
m2enqqObahDHB5jnGOLmbasizvSVqypfM9UCQCQl8xIqy+YgURXzXCN+kwUgHinr
utZms87Jyi+D8Br8NY0+Nlf+zHvXAomD2W5CsEK7C+8SLBr3k/TsnRWHJuECQHFE
9RA2OP8WoaLPuGCyFXaxzICThSRZYluVnWkZtxsBhW2W8z1b8PvWUE7kMy7Tnkze
JS2LSnaNHoyxi7IaPQUCQCwWU4U+v4lD7uYBw00Ga/xt+7+UqFPlPVdz1yyr4q24
Zxaw0LgmuEvgU5dycq8N7JxjTubX0MIRR+G9fmDBBl8=
-----END RSA PRIVATE KEY-----`

function b64url (input) {
  return Buffer.from(input).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function forgeAdminToken () {
  const header = b64url(JSON.stringify({ typ: 'JWT', alg: 'RS256' }))
  const payload = b64url(JSON.stringify({
    data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' },
    iat: Math.floor(Date.now() / 1000)
  }))
  const signingInput = `${header}.${payload}`
  const signature = crypto.createSign('RSA-SHA256').update(signingInput).sign(LEAKED_PRIVATE_KEY)
  return `${signingInput}.${b64url(signature)}`
}

test('F1: підроблений старим ключем адмін-токен відхиляється', async () => {
  const token = forgeAdminToken()
  const res = await fetch(`${BASE}/api/Users`, {
    headers: { Authorization: `Bearer ${token}` }
  })
  assert.notStrictEqual(res.status, 200,
    'сервер прийняв токен, підписаний витоковим ключем — підробку JWT не усунено')
})

// Новий приватний ключ не віддається через /encryptionkeys
test('Приватний ключ недоступний через /encryptionkeys', async () => {
  const res = await fetch(`${BASE}/encryptionkeys/jwt.priv`)
  assert.notStrictEqual(res.status, 200,
    'приватний ключ завантажується через /encryptionkeys — ключ опинився в каталозі, що віддається')
})
