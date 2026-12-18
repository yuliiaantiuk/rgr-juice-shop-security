# РГР "Безпека програмного забезпечення"

Артефакти до розрахунково-графічної роботи. **Варіант 1**: об'єкт аудиту - [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) **v17.1.1** (Node.js), профіль - **контроль доступу та автентифікація**.

Усі дії виконувалися виключно над локальним ізольованим екземпляром застосунку (`http://127.0.0.1:3000`), без втручання у сторонні системи.

## Структура

| Тека | Етап / розділ звіту | Вміст |
|---|---|---|
| `stage1-threat-model/` | Розділ 1 | Модель загроз (`threat_model.md`), діаграма потоків даних (`dfd.mmd`, `dfd.png`) |
| `calc/` | Розділ 1 | Калькулятор CVSS 3.1 (`cvss.py`) і вектори 16 загроз (`scoring.py`) |
| `stage2-automated-analysis/` | Розділ 2 | Повні звіти сканування: `gitleaks.json`, `semgrep.json`, `npm-audit.json`, `sbom.json` (CycloneDX) |
| `stage3-manual-verification/` | Розділ 3 | PoC для ручної перевірки: `forge_jwt.js` (підробка JWT), `totp.py` (генерація 2FA-коду) |
| `stage4-remediation/` | Розділ 4 | `fixes.patch` - усі виправлення (diff); `modified-src/` - повні модифіковані файли; `reports-after/` - повторні сканування; `tests/` - регресійні тести |

Об'єкт аудиту — сторонній застосунок **OWASP Juice Shop v17.1.1**, тому його повний код наведено в офіційному репозиторії, тут включено тільки необхідні зміни:

- `stage4-remediation/modified-src/` - повні модифіковані файли (`lib/insecurity.ts`, `routes/login.ts`, `routes/search.ts`, `routes/fileServer.ts`, `server.ts`, `package.json`);
- `stage4-remediation/fixes.patch` — ті самі зміни у форматі.

## Відтворення

### Розгортання цілі
```
docker run -d --name juice-shop --restart unless-stopped \
  -p 127.0.0.1:3000:3000 --cap-drop=ALL bkimminich/juice-shop:v17.1.1
```

### Застосування виправлень
```
git clone --depth 1 --branch v17.1.1 https://github.com/juice-shop/juice-shop juice-shop-src
cd juice-shop-src
git apply ../stage4-remediation/fixes.patch
```

### Регресійні тести (без складання застосунку)
```
cd stage4-remediation/tests/login-query
node --test
```
Кожна тека містить `*.fixed.js` (виправлена логіка), `*.vuln.js` (вразлива) і `*.test.js`. Тест проходить на виправленому коді й падає на вразливому.

### Калькулятор CVSS
```
python calc/scoring.py
```
