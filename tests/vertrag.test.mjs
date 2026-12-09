class Vertrag {
  static wrong = { text: [5, 'Text erwartet.'], textarea: [5, 'Text erwartet.'], email: ['kein-at', 'Bitte gültige E-Mail-Adresse.'], int: ['abc', 'Ganze Zahl erwartet.'], number: ['abc', 'Zahl erwartet.'], bool: ['ja', 'Ja oder Nein erwartet.'], date: ['2026-02-30', 'Ungültiges Datum.'], select: ['__keine__', 'Ungültiger Wert.'] };

  constructor(argv, env) {
    const [, , base = 'http://127.0.0.1:8000', ...flags] = argv;
    this.env = env;
    this.base = base;
    this.production = flags.includes('production');
    this.wasm = flags.includes('wasm');
    this.seite = flags.includes('seite');
    this.cookieName = this.production ? '__Host-csrf' : 'csrf';
    this.sessionName = this.production ? '__Host-session' : 'session';
    this.host = new URL(base).host;
    this.email = env.VERTRAG_EMAIL || '';
    this.password = env.VERTRAG_PASSWORT || '';
    this.fail = [];
    this.count = 0;
    this.token = '';
    this.cookie = '';
    this.valid = {};
  }

  check(name, ok, detail = '') {
    this.count += 1;
    if (this.env.VERTRAG_SPUR) console.log(`${ok ? 'ok' : 'FEHLER'} ${name}`);
    if (!ok) this.fail.push(`${name}${detail ? `: ${detail}` : ''}`);
  }

  get(path, init = {}) {
    return fetch(`${this.base}${path}`, { redirect: 'manual', ...init });
  }

  async json(response) {
    try {
      return await response.json();
    } catch {
      return null;
    }
  }

  post(body, headers = {}) {
    return this.get('/api/echo', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });
  }

  send(method, path, body, session = '') {
    return this.get(`/api${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...this.valid, cookie: session ? `${this.cookie}; ${this.sessionName}=${session}` : this.cookie },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  }

  sessionOf(response) {
    return ((response.headers.get('set-cookie') || '').match(new RegExp(`${this.sessionName}=([^;]*)`)) || [])[1] || '';
  }

  async expect(name, response, status, code = null, fields = null) {
    const data = status === 204 ? null : await this.json(response);
    const ok = response.status === status && (!code || data?.error?.code === code) && (!fields || Object.entries(fields).every(([key, value]) => data?.error?.fields?.[key] === value));
    this.check(name, ok, `${response.status} ${JSON.stringify(data)}`);
    return data;
  }

  static sample(field, n) {
    const bounded = Math.min(Math.max(1, field.min ?? -Infinity), field.max ?? Infinity);
    const values = { text: `Vertrag ${n}`.slice(0, field.max ?? 200), textarea: 'Vertragstext', email: `vertrag-${n}@example.org`, int: Math.ceil(bounded), number: bounded, bool: true, date: '2026-11-02', select: field.options?.[0]?.value };
    return values[field.type];
  }

  async shell() {
    const home = await this.get('/');
    const setCookie = home.headers.get('set-cookie') || '';
    this.token = (setCookie.match(new RegExp(`${this.cookieName}=([^;]+)`)) || [])[1] || '';
    const csp = home.headers.get('content-security-policy') || '';
    this.check('Startseite 200 HTML', home.status === 200 && (home.headers.get('content-type') || '').includes('text/html'), `${home.status}`);
    this.check('CSP streng mit WASM', csp.includes("script-src 'self' 'wasm-unsafe-eval'") && csp.includes("frame-ancestors 'none'") && !csp.includes('unsafe-inline'), csp);
    this.check('Sicherheitsköpfe', home.headers.get('x-frame-options') === 'DENY' && home.headers.get('x-content-type-options') === 'nosniff' && home.headers.get('referrer-policy') === 'strict-origin-when-cross-origin' && home.headers.get('cross-origin-opener-policy') === 'same-origin');
    this.check(this.production ? 'HSTS in Produktion' : 'kein HSTS in Entwicklung', this.production === Boolean(home.headers.get('strict-transport-security')));
    this.check('CSRF-Cookie gesetzt', this.token.length >= 32 && /SameSite=Strict/i.test(setCookie) && /Path=\//i.test(setCookie) && this.production === /Secure/i.test(setCookie), setCookie);
    this.check('Statisch no-cache', home.headers.get('cache-control') === 'no-cache', home.headers.get('cache-control'));
    this.cookie = `${this.cookieName}=${this.token}`;
    this.valid = { cookie: this.cookie, 'x-csrf-token': this.token, origin: `http://${this.host}` };
    const again = await this.get('/', { headers: { cookie: this.cookie } });
    this.check('kein neues Cookie, wenn vorhanden', !again.headers.get('set-cookie'));
    return home;
  }

  async files(home) {
    const types = { '/app.js': 'javascript', '/styles.css': 'text/css', '/manifest.webmanifest': 'application/manifest+json', '/app-icon.png': 'image/png', '/favicon.svg': 'image/svg+xml' };
    if (this.wasm) types['/app.wasm'] = 'application/wasm';
    for (const [path, type] of Object.entries(types)) {
      const response = await this.get(path);
      this.check(`Dateityp ${path}`, response.status === 200 && (response.headers.get('content-type') || '').includes(type), `${response.status} ${response.headers.get('content-type')}`);
    }
    const script = await this.get('/app.js', { headers: { 'accept-encoding': 'gzip' } });
    this.check('Kompression gzip', ['gzip', 'br'].includes(script.headers.get('content-encoding')), `${script.headers.get('content-encoding')}`);
    const page = await (await this.get('/')).text();
    const versioned = page.match(/src="\/app\.js\?v=([0-9a-f]+)"/);
    if (this.production) {
      this.check('Produktion: Dateien versioniert', Boolean(versioned) && /href="\/styles\.css\?v=[0-9a-f]+"/.test(page));
      const immutable = await this.get(`/app.js?v=${versioned ? versioned[1] : 'x'}`);
      this.check('Produktion: versionierte Datei dauerhaft im Cache', (immutable.headers.get('cache-control') || '').includes('immutable'), immutable.headers.get('cache-control'));
      const foreignQuery = await this.get('/app.js?rev=5');
      this.check('Produktion: fremder Parameter nicht dauerhaft gecacht', foreignQuery.headers.get('cache-control') === 'no-cache', foreignQuery.headers.get('cache-control'));
      const etag = home.headers.get('etag');
      const fresh = await this.get('/', { headers: { 'if-none-match': etag || '' } });
      this.check('Produktion: index.html 304 bei gleichem ETag', Boolean(etag) && fresh.status === 304, `${fresh.status} ${etag}`);
      const deep = await this.get('/kunden/42');
      this.check('Produktion: App-Adresse mit Versionen', (await deep.text()).includes('/app.js?v='));
    } else {
      this.check('Entwicklung: keine Versionsnummern', !versioned && page.includes('src="/app.js"'));
    }
    const spa = await this.get('/kunden/42/bearbeiten');
    this.check('SPA-Rückfall auf index.html', spa.status === 200 && (await spa.text()).includes('data-role="page"'));
    const missingFile = await this.get('/fehlt.css');
    const missingBody = await this.json(missingFile);
    this.check('fehlende Datei 404 als JSON', missingFile.status === 404 && missingBody?.error?.code === 'not_found', `${missingFile.status}`);
    const icon = await this.get('/favicon.ico');
    this.check('favicon.ico leitet mit 308 um', icon.status === 308 && icon.headers.get('location') === '/favicon.svg', `${icon.status}`);
  }

  async api() {
    const health = await this.get('/api/health');
    const healthBody = await this.json(health);
    this.check('Health ok mit Datenbank', health.status === 200 && healthBody?.status === 'ok' && healthBody?.database === 'ok' && Object.keys(healthBody).length === 2 && health.headers.get('cache-control') === 'no-store', `${health.status} ${JSON.stringify(healthBody)} ${health.headers.get('cache-control')}`);
    const unknown = await this.get('/api/gibtsnicht');
    this.check('unbekannte API 404 als JSON', unknown.status === 404 && (await this.json(unknown))?.error?.code === 'not_found', `${unknown.status}`);
    const noToken = await this.post(JSON.stringify({ text: 'x' }), { cookie: this.cookie, origin: `http://${this.host}` });
    this.check('CSRF: ohne Header gesperrt', noToken.status === 403 && (await this.json(noToken))?.error?.code === 'csrf', `${noToken.status}`);
    const wrongToken = await this.post(JSON.stringify({ text: 'x' }), { ...this.valid, 'x-csrf-token': 'falsch' });
    this.check('CSRF: falscher Token gesperrt', wrongToken.status === 403, `${wrongToken.status}`);
    const foreign = await this.post(JSON.stringify({ text: 'x' }), { ...this.valid, origin: 'https://boese.example' });
    this.check('CSRF: fremde Herkunft gesperrt', foreign.status === 403, `${foreign.status}`);
  }

  async validation() {
    const echo = await this.post(JSON.stringify({ text: '  Hallo Köln  ' }), this.valid);
    this.check('Echo gültig und getrimmt', echo.status === 200 && (await this.json(echo))?.text === 'Hallo Köln', `${echo.status}`);
    const cases = [
      ['Pflichtfeld fehlt', JSON.stringify({}), 'text', 'Pflichtfeld.'],
      ['nur Leerzeichen', JSON.stringify({ text: '   ' }), 'text', 'Pflichtfeld.'],
      ['zu lang', JSON.stringify({ text: 'x'.repeat(201) }), 'text', 'Zu lang.'],
      ['falscher Typ', JSON.stringify({ text: 5 }), 'text', 'Text erwartet.'],
      ['null statt Text', JSON.stringify({ text: null }), 'text', 'Text erwartet.'],
      ['kein Objekt', JSON.stringify([1, 2]), '_', 'Ungültiger Wert.'],
      ['kaputtes JSON', '{"text":', '_', 'Ungültige Daten.']
    ];
    for (const [name, body, field, message] of cases) {
      const response = await this.post(body, this.valid);
      const data = await this.json(response);
      this.check(`Validierung: ${name}`, response.status === 422 && data?.error?.code === 'validation' && data?.error?.fields?.[field] === message, `${response.status} ${JSON.stringify(data)}`);
    }
    const wrongMethod = await this.get('/api/health', { method: 'POST', headers: this.valid });
    this.check('falsche Methode 405 als JSON', wrongMethod.status === 405 && (await this.json(wrongMethod))?.error?.code === 'method_not_allowed', `${wrongMethod.status}`);
    const unknownPost = await this.get('/api/gibtsnicht', { method: 'POST', headers: this.valid });
    this.check('unbekannte API per POST 404', unknownPost.status === 404 && (await this.json(unknownPost))?.error?.code === 'not_found', `${unknownPost.status}`);
  }

  async limits() {
    const huge = JSON.stringify({ text: 'x'.repeat(3 * 1024 * 1024) });
    const tooLarge = await this.post(huge, this.valid);
    this.check('zu große Anfrage 413', tooLarge.status === 413 && (await this.json(tooLarge))?.error?.code === 'too_large', `${tooLarge.status}`);
    const encoder = new TextEncoder();
    const chunks = new ReadableStream({
      start(controller) {
        for (let i = 0; i < 48; i += 1) controller.enqueue(encoder.encode('x'.repeat(64 * 1024)));
        controller.close();
      }
    });
    const tooLargeStream = await this.get('/api/echo', { method: 'POST', headers: { 'content-type': 'application/json', ...this.valid }, body: chunks, duplex: 'half' }).catch(() => null);
    this.check('zu große Anfrage ohne Längenangabe abgelehnt', tooLargeStream === null || (tooLargeStream.status === 413 && (await this.json(tooLargeStream))?.error?.code === 'too_large'), `${tooLargeStream?.status}`);
    const afterLarge = await this.get('/api/health');
    this.check('Server nach zu großen Anfragen gesund', afterLarge.status === 200, `${afterLarge.status}`);
  }

  async anonymous() {
    await this.expect('Anmeldung: ohne Sitzung 401', await this.send('GET', '/auth/me'), 401, 'unauthorized');
    await this.expect('Anmeldung: Benutzerliste ohne Sitzung 401', await this.send('GET', '/users'), 401, 'unauthorized');
    await this.expect('Anmeldung: Anlegen ohne Sitzung 401', await this.send('POST', '/users', {}), 401, 'unauthorized');
    await this.expect('Anmeldung: Pflichtfelder', await this.send('POST', '/auth/login', {}), 422, 'validation', { email: 'Pflichtfeld.', password: 'Pflichtfeld.' });
    const stranger = `niemand-${Date.now()}@example.org`;
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const response = await this.send('POST', '/auth/login', { email: stranger, password: 'falsch-falsch' });
      if (attempt === 1) await this.expect('Anmeldung: falsche Daten 401', response, 401, 'login_failed');
      else await response.arrayBuffer();
    }
    const braked = await this.send('POST', '/auth/login', { email: stranger.toUpperCase(), password: 'falsch-falsch' });
    this.check('Anmeldung: Bremse nach 5 Fehlversuchen', braked.status === 429 && Number(braked.headers.get('retry-after')) > 0 && (await this.json(braked))?.error?.code === 'too_many', `${braked.status} ${braked.headers.get('retry-after')}`);
    const crowd = `gleichzeitig-${Date.now()}@example.org`;
    const burst = await Promise.all(Array.from({ length: 8 }, () => this.send('POST', '/auth/login', { email: crowd, password: 'falsch-falsch' })));
    await Promise.all(burst.map((response) => response.arrayBuffer()));
    const statuses = burst.map((response) => response.status);
    this.check('Anmeldung: Bremse hält bei gleichzeitigen Versuchen', statuses.filter((status) => status === 401).length === 5 && statuses.filter((status) => status === 429).length === 3, statuses.join(' '));
    const loggedOut = await this.send('POST', '/auth/logout');
    this.check('Abmelden ohne Sitzung 204 und Cookie gelöscht', loggedOut.status === 204 && /Max-Age=0/i.test(loggedOut.headers.get('set-cookie') || ''), `${loggedOut.status} ${loggedOut.headers.get('set-cookie')}`);
    await this.expect('Schema ohne Sitzung 401', await this.send('GET', '/schema'), 401, 'unauthorized');
  }

  async resource(resource, session) {
    const label = `Ressource ${resource.name}`;
    const n = `${Date.now()}${Math.floor(Math.random() * 1000)}`;
    const item = Object.fromEntries(resource.fields.map((field) => [field.name, Vertrag.sample(field, n)]));
    await this.expect(`${label}: ohne Sitzung 401`, await this.send('GET', `/${resource.name}`), 401, 'unauthorized');
    const required = resource.fields.find((field) => field.required && field.type !== 'bool');
    if (required) await this.expect(`${label}: Pflichtfeld ${required.name}`, await this.send('POST', `/${resource.name}`, {}, session), 422, 'validation', { [required.name]: 'Pflichtfeld.' });
    for (const field of resource.fields) {
      const [value, message] = Vertrag.wrong[field.type];
      await this.expect(`${label}: Typprüfung ${field.name}`, await this.send('POST', `/${resource.name}`, { ...item, [field.name]: value }, session), 422, 'validation', { [field.name]: message });
    }
    const created = await this.expect(`${label}: anlegen 201`, await this.send('POST', `/${resource.name}`, item, session), 201);
    this.check(`${label}: angelegte Werte`, Number.isInteger(created?.id) && resource.fields.every((field) => created?.[field.name] === item[field.name]), JSON.stringify(created));
    const one = await this.expect(`${label}: lesen`, await this.send('GET', `/${resource.name}/${created?.id}`, undefined, session), 200);
    this.check(`${label}: gelesen wie angelegt`, one?.id === created?.id);
    const searchable = resource.fields.find((field) => ['text', 'email'].includes(field.type));
    if (searchable) {
      const found = await this.expect(`${label}: Suche`, await this.send('GET', `/${resource.name}?q=${encodeURIComponent(item[searchable.name])}&limit=1`, undefined, session), 200);
      this.check(`${label}: Suche findet und begrenzt`, found?.total >= 1 && found?.items?.length === 1 && found.items[0].id === created?.id, JSON.stringify(found));
    }
    const listed = await this.expect(`${label}: Liste`, await this.send('GET', `/${resource.name}?sort=id&order=desc&limit=5`, undefined, session), 200);
    this.check(`${label}: Liste mit Gesamtzahl, neueste zuerst`, listed?.total >= 1 && listed?.items?.[0]?.id === created?.id, JSON.stringify(listed?.items?.[0]));
    const patched = await this.expect(`${label}: ändern ohne Felder`, await this.send('PATCH', `/${resource.name}/${created?.id}`, {}, session), 200);
    this.check(`${label}: unverändert`, patched?.id === created?.id);
    await this.expect(`${label}: ungültige Nummer 404`, await this.send('GET', `/${resource.name}/abc`, undefined, session), 404, 'not_found');
    this.check(`${label}: löschen 204`, (await this.send('DELETE', `/${resource.name}/${created?.id}`, undefined, session)).status === 204);
    await this.expect(`${label}: gelöscht 404`, await this.send('GET', `/${resource.name}/${created?.id}`, undefined, session), 404, 'not_found');
  }

  async signedIn() {
    const { email, password } = this;
    const login = await this.send('POST', '/auth/login', { email: ` ${email.toUpperCase()} `, password });
    const first = this.sessionOf(login);
    const raw = login.headers.get('set-cookie') || '';
    const account = await this.expect('Anmeldung: richtige Daten 200', login, 200);
    this.check('Anmeldung: Konto mit Mandant', account?.email === email.toLowerCase() && account?.role === 'admin' && Number.isInteger(account?.tenant?.id) && account?.active === true, JSON.stringify(account));
    this.check('Anmeldung: Sitzungs-Cookie sicher', first.length >= 32 && /HttpOnly/i.test(raw) && /SameSite=Lax/i.test(raw) && /Path=\//i.test(raw) && /Max-Age=\d+/i.test(raw) && this.production === /Secure/i.test(raw), raw);
    const me = await this.expect('Anmeldung: eigenes Konto', await this.send('GET', '/auth/me', undefined, first), 200);
    this.check('Anmeldung: eigenes Konto stimmt', me?.id === account?.id && me?.tenant?.name === account?.tenant?.name);
    const list = await this.expect('Benutzer: Liste für Admin', await this.send('GET', '/users', undefined, first), 200);
    this.check('Benutzer: Liste nur eigener Mandant', Array.isArray(list) && list.some((user) => user.id === account?.id) && list.every((user) => user.tenant?.id === account?.tenant?.id));
    await this.expect('Benutzer: Prüfung aller Felder', await this.send('POST', '/users', { email: 'kein', name: ' ', role: 'chef', password: 'kurz' }, first), 422, 'validation', { email: 'Bitte gültige E-Mail-Adresse.', name: 'Pflichtfeld.', role: 'Ungültiger Wert.', password: 'Mindestens 10 Zeichen.' });
    const userEmail = `nutzer-${Date.now()}@example.org`;
    const created = await this.expect('Benutzer: anlegen 201', await this.send('POST', '/users', { email: userEmail.toUpperCase(), name: ' Nutzer ', role: 'user', password: 'geheim-geheim' }, first), 201);
    this.check('Benutzer: angelegt im eigenen Mandanten', created?.email === userEmail && created?.name === 'Nutzer' && created?.role === 'user' && created?.tenant?.id === account?.tenant?.id, JSON.stringify(created));
    await this.expect('Benutzer: doppelte E-Mail 409', await this.send('POST', '/users', { email: userEmail, name: 'X', role: 'user', password: 'geheim-geheim' }, first), 409, 'conflict');
    const userLogin = await this.send('POST', '/auth/login', { email: userEmail, password: 'geheim-geheim' });
    const user = this.sessionOf(userLogin);
    await this.expect('Benutzer: kann sich anmelden', userLogin, 200);
    await this.expect('Rollen: Nutzer sieht keine Benutzerliste', await this.send('GET', '/users', undefined, user), 403, 'forbidden');
    await this.expect('Benutzer: Typprüfung', await this.send('PATCH', `/users/${created?.id}`, { active: 'ja' }, first), 422, 'validation', { active: 'Ja oder Nein erwartet.' });
    const locked = await this.expect('Benutzer: sperren', await this.send('PATCH', `/users/${created?.id}`, { active: false }, first), 200);
    this.check('Benutzer: gesperrt', locked?.active === false);
    await this.expect('Benutzer: Sperre beendet Sitzung', await this.send('GET', '/auth/me', undefined, user), 401, 'unauthorized');
    await this.expect('Benutzer: gesperrt keine Anmeldung', await this.send('POST', '/auth/login', { email: userEmail, password: 'geheim-geheim' }), 401, 'login_failed');
    await this.expect('Benutzer: eigenes Konto nicht herabstufen', await this.send('PATCH', `/users/${account?.id}`, { role: 'user' }, first), 409, 'self');
    await this.expect('Benutzer: fremde Nummer 404', await this.send('PATCH', '/users/999999999', { name: 'X' }, first), 404, 'not_found');
    await this.expect('Benutzer: ungültige Nummer 404', await this.send('PATCH', '/users/abc', { name: 'X' }, first), 404, 'not_found');
    const schema = await this.expect('Schema für Angemeldete', await this.send('GET', '/schema', undefined, first), 200);
    this.check('Schema: Ressourcen als Liste', Array.isArray(schema?.resources) && schema.resources.every((resource) => resource.name && Array.isArray(resource.fields)), JSON.stringify(schema));
    for (const resource of schema?.resources || []) await this.resource(resource, first);
    const second = this.sessionOf(await this.send('POST', '/auth/login', { email, password }));
    await this.expect('Passwort: altes falsch', await this.send('POST', '/auth/password', { current: 'falsch-falsch', password: 'neues-passwort-1' }, first), 422, 'validation', { current: 'Passwort falsch.' });
    await this.expect('Passwort: neues zu kurz', await this.send('POST', '/auth/password', { current: password, password: 'kurz' }, first), 422, 'validation', { password: 'Mindestens 10 Zeichen.' });
    const changed = await this.send('POST', '/auth/password', { current: password, password: 'neues-passwort-1' }, first);
    const third = this.sessionOf(changed);
    this.check('Passwort: geändert mit neuer Sitzung', changed.status === 204 && third.length >= 32 && third !== first, `${changed.status}`);
    await this.expect('Passwort: andere Sitzungen beendet', await this.send('GET', '/auth/me', undefined, second), 401, 'unauthorized');
    await this.expect('Passwort: alte Sitzung beendet', await this.send('GET', '/auth/me', undefined, first), 401, 'unauthorized');
    await this.expect('Passwort: neue Sitzung gültig', await this.send('GET', '/auth/me', undefined, third), 200);
    const restored = await this.send('POST', '/auth/password', { current: 'neues-passwort-1', password }, third);
    const fourth = this.sessionOf(restored);
    this.check('Passwort: zurückgesetzt', restored.status === 204 && fourth.length >= 32, `${restored.status}`);
    const logout = await this.send('POST', '/auth/logout', undefined, fourth);
    this.check('Abmelden 204', logout.status === 204, `${logout.status}`);
    await this.expect('Abmelden beendet Sitzung', await this.send('GET', '/auth/me', undefined, fourth), 401, 'unauthorized');
  }

  static pageFiles = {
    '/app.js': 'text/javascript; charset=utf-8',
    '/styles.css': 'text/css; charset=utf-8',
    '/favicon.svg': 'image/svg+xml',
    '/sprache/rust.svg': 'image/svg+xml',
    '/sprache/python.svg': 'image/svg+xml',
    '/favicon.ico': 'image/x-icon',
    '/icons/apple-touch-icon.png': 'image/png',
    '/icons/android-chrome-192x192.png': 'image/png',
    '/icons/android-chrome-512x512.png': 'image/png',
    '/icons/maskable-icon-512x512.png': 'image/png',
    '/manifest.webmanifest': 'application/manifest+json'
  };

  static pageHeaders = {
    'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=31536000',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'x-robots-tag': 'noindex, nofollow',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()'
  };

  async pageResponse(name, path, type, cache, status = 200) {
    const get = await this.get(path);
    const body = Buffer.from(await get.arrayBuffer());
    const head = await this.get(path, { method: 'HEAD' });
    this.check(`Seite ${name}: Status`, get.status === status && head.status === status, `${get.status} ${head.status}`);
    this.check(`Seite ${name}: Typ`, get.headers.get('content-type') === type, `${get.headers.get('content-type')}`);
    this.check(`Seite ${name}: Cache-Control`, get.headers.get('cache-control') === cache, `${get.headers.get('cache-control')}`);
    this.check(`Seite ${name}: Content-Length`, Number(get.headers.get('content-length')) === body.length && Number(head.headers.get('content-length')) === body.length, `${get.headers.get('content-length')} ${head.headers.get('content-length')} ${body.length}`);
    this.check(`Seite ${name}: HEAD ohne Inhalt`, (await head.arrayBuffer()).byteLength === 0);
    for (const [header, value] of Object.entries(Vertrag.pageHeaders)) this.check(`Seite ${name}: ${header}`, get.headers.get(header) === value && head.headers.get(header) === value, `${get.headers.get(header)}`);
    return { body, response: get };
  }

  async page() {
    for (const [path, type] of Object.entries(Vertrag.pageFiles)) {
      const { body } = await this.pageResponse(path, path, type, 'no-cache');
      this.check(`Seite ${path}: nicht leer`, body.length > 0);
    }
    const index = await this.pageResponse('/', '/', 'text/html; charset=utf-8', 'no-cache');
    this.check('Seite /: index.html mit Seitenrahmen', index.body.toString().includes('data-role="page"'));
    for (const path of ['/kunden/42', '/kunden/42?x=1', '/fehlt.css', '/api', '/index.html']) {
      const { body } = await this.pageResponse(`Rückfall ${path}`, path, 'text/html; charset=utf-8', 'no-cache');
      this.check(`Seite Rückfall ${path}: index.html`, body.equals(index.body));
    }
    const missing = '{"error": {"code": "not_found", "message": "Unbekannte Anfrage."}}';
    for (const path of ['/api/gibtsnicht', '/api/', '/api/x/y']) {
      const { body } = await this.pageResponse(`API ${path}`, path, 'application/json; charset=utf-8', 'no-store', 404);
      this.check(`Seite API ${path}: Fehlerformat`, body.toString() === missing, body.toString());
    }
    const crt = await this.get('/tower-ca.crt');
    await crt.arrayBuffer();
    this.check('Seite /tower-ca.crt: Typ und Cache bei Erfolg, sonst Fehlerformat', crt.status === 200 ? crt.headers.get('content-type') === 'application/x-x509-ca-cert' && crt.headers.get('cache-control') === 'no-cache' : crt.status === 500 && crt.headers.get('cache-control') === 'no-store', `${crt.status}`);
    const after = await this.get('/app.js');
    await after.arrayBuffer();
    this.check('Seite nach allen Anfragen gesund', after.status === 200, `${after.status}`);
  }

  async run() {
    if (this.seite) {
      await this.page();
      return this.report('Seite');
    }
    const home = await this.shell();
    await this.files(home);
    await this.api();
    await this.validation();
    await this.limits();
    await this.anonymous();
    if (this.email && this.password) await this.signedIn();
    else console.log('Hinweis: Anmeldeablauf nur mit VERTRAG_EMAIL und VERTRAG_PASSWORT eines Admins geprüft.');
    return this.report(this.production ? 'Produktion' : 'Entwicklung');
  }

  report(label) {
    if (this.fail.length) {
      console.log(`FEHLER ${this.fail.length}/${this.count}:\n- ${this.fail.join('\n- ')}`);
      return 1;
    }
    console.log(`OK: ${this.count}/${this.count} Vertragsprüfungen (${label})`);
    return 0;
  }
}

process.exitCode = await new Vertrag(process.argv, process.env).run();
