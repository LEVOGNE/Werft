import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, cpSync, existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { tmpdir } from 'node:os';
import tls from 'node:tls';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

class Vergleich {
  static root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  static pythonPort = 8471;
  static rustPort = 8472;
  static ignored = new Set(['date', 'connection', 'keep-alive', 'transfer-encoding']);
  static extra = ['/', '/index.html', '/kunden/42', '/kunden/42?x=1', '/app.js?v=1', '/app.js/', '//app.js', '/fehlt.css', '/api', '/api?x=1', '/api/', '/api/gibtsnicht', '/api/chat', '/api/auftrag/x', '/a%20b', '/%2e%2e/etc/passwd', '/api/bericht/beispiel-20261209-101010', '/api/bericht/beispiel-20261208-090000', '/api/bericht/gibt-es-nicht', '/api/bericht/Gross', '/api/bericht/a_b', '/api/bericht/', '/api/bericht/beispiel-20261209-101010?x=1'];
  static wrapper = [
    'import importlib.util, pathlib, sys',
    'spec = importlib.util.spec_from_file_location("strecke", sys.argv[1])',
    'modul = importlib.util.module_from_spec(spec)',
    'sys.modules["strecke"] = modul',
    'spec.loader.exec_module(modul)',
    'wurzel = pathlib.Path(sys.argv[3])',
    'def verschieben(pfad):',
    '    return wurzel / str(pfad).lstrip("/") if isinstance(pfad, pathlib.Path) and str(pfad).startswith(("/srv", "/etc", "/usr", "/run")) else pfad',
    'for name, wert in list(vars(modul.Ort).items()):',
    '    if name in ("CODE", "SEITE"):',
    '        continue',
    '    if isinstance(wert, pathlib.Path):',
    '        setattr(modul.Ort, name, verschieben(wert))',
    '    elif isinstance(wert, dict):',
    '        setattr(modul.Ort, name, {verschieben(schluessel): verschieben(inhalt) for schluessel, inhalt in wert.items()})',
    'modul.KiKasse.DATEI = modul.Ort.KASSEN[modul.Ort.PRUEF]',
    'modul.Server.GEPLANT = verschieben(modul.Server.GEPLANT)',
    'modul.Server.NOETIG = verschieben(modul.Server.NOETIG)',
    'ordner = pathlib.Path(sys.argv[2])',
    'modul.Einstellungen.DATEI = verschieben(modul.Einstellungen.DATEI)',
    'modul.Einstellungen._daten = None',
    'modul.Anfrage.TOWER = ("127.0.0.1", "::1", modul.Einstellungen.wert("adresse"))',
    'modul.Anfrage.HERKUNFT = f"https://{modul.Einstellungen.wert(\'adresse\')}"',
    'modul.Ort.TLS = ordner',
    'modul.Zertifikat.ORDNER = ordner',
    'modul.Seite.DATEIEN["/tower-ca.crt"] = (str(ordner / "ca.crt"), "application/x-x509-ca-cert")',
    'sys.exit(modul.Strecke().ausfuehren("strecke.seite"))'
  ].join('\n');

  constructor(env) {
    this.env = env;
    this.fail = [];
    this.count = 0;
    this.children = [];
    this.secrets = [];
    this.bodies = { python: [], rust: [] };
    this.temp = mkdtempSync(join(tmpdir(), 'werft-vergleich-'));
    this.wurzel = { python: this.tree('wurzel-python'), rust: this.tree('wurzel-rust') };
  }

  tree(name) {
    const wurzel = join(this.temp, name);
    cpSync(join(Vergleich.root, 'tests', 'beispiele', 'lage', 'wurzel'), wurzel, { recursive: true });
    const status = join(wurzel, 'srv', 'pruef', 'projekte', 'beispiel', 'target', 'strecke');
    mkdirSync(status, { recursive: true });
    copyFileSync(join(Vergleich.root, 'tests', 'beispiele', 'lage', 'projekt-status.json'), join(status, 'status.json'));
    for (const briefkasten of ['wunsch', 'entscheidung', 'schluessel', 'vorschau']) mkdirSync(join(wurzel, 'srv', 'auftrag', briefkasten), { recursive: true });
    return wurzel;
  }

  check(name, ok, detail = '') {
    this.count += 1;
    if (!ok) this.fail.push(`${name}${detail ? `: ${detail}` : ''}`);
  }

  program() {
    if (this.env.WERFT_PROGRAMM) return this.env.WERFT_PROGRAMM;
    const built = spawnSync('cargo', ['build', '--quiet', '--message-format=json'], { cwd: Vergleich.root, encoding: 'utf8', maxBuffer: 1 << 28 });
    if (built.status !== 0) throw new Error(`cargo build gescheitert:\n${built.stderr}`);
    const lines = built.stdout.split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return {}; } });
    const artifact = lines.filter((line) => line.reason === 'compiler-artifact' && line.target?.name === 'werft' && line.target.kind?.includes('bin') && line.executable).pop();
    if (!artifact) throw new Error('Programm werft nicht gefunden');
    return artifact.executable;
  }

  start(command, args, env, name) {
    const child = spawn(command, args, { env: { PATH: this.env.PATH, HOME: this.temp, ...env }, stdio: ['ignore', 'ignore', 'pipe'] });
    child.log = '';
    child.stderr.on('data', (chunk) => { child.log += chunk; });
    child.name = name;
    this.children.push(child);
    return child;
  }

  async waitFor(port, child) {
    for (let attempt = 0; attempt < 300; attempt += 1) {
      if (child.exitCode !== null) throw new Error(`${child.name} beendet (${child.exitCode}):\n${child.log}`);
      const open = await new Promise((done) => {
        const socket = net.connect(port, '127.0.0.1');
        socket.once('connect', () => { socket.destroy(); done(true); });
        socket.once('error', () => done(false));
      });
      if (open) return;
      await new Promise((done) => setTimeout(done, 100));
    }
    throw new Error(`${child.name} antwortet nicht auf Port ${port}:\n${child.log}`);
  }

  startPython() {
    const wrapper = join(this.temp, 'python-start.py');
    writeFileSync(wrapper, Vergleich.wrapper);
    mkdirSync(join(this.temp, 'python-tls'));
    return this.start('python3', ['-B', wrapper, join(Vergleich.root, 'strecke', 'strecke.py'), join(this.temp, 'python-tls'), this.wurzel.python], { WERFT_PORT: String(Vergleich.pythonPort), HOME: join(this.wurzel.python, 'srv', 'seite') }, 'Python-Seite');
  }

  startRust(program) {
    const folder = join(this.temp, 'rust');
    mkdirSync(folder);
    const copy = join(folder, 'werft');
    try { linkSync(program, copy); } catch { copyFileSync(program, copy); }
    symlinkSync(join(Vergleich.root, 'strecke', 'seite'), join(folder, 'seite'));
    mkdirSync(join(this.temp, 'rust-tls'));
    return this.start(copy, ['seite'], { HOME: '/srv/seite', WERFT_PORT: String(Vergleich.rustPort), WERFT_TLS: join(this.temp, 'rust-tls'), WERFT_WURZEL: this.wurzel.rust, WERFT_OHNE_ANMELDUNG: 'nur-vergleichstest' }, 'Rust-Seite');
  }

  paths() {
    const source = readFileSync(join(Vergleich.root, 'strecke', 'strecke.py'), 'utf8');
    const block = source.slice(source.indexOf('    DATEIEN = {'), source.indexOf('    JSON = "application/json'));
    const files = [...block.matchAll(/^\s+"(\/[^"]+)": \(/gm)].map((match) => match[1]);
    this.check('Python-Tafel DATEIEN gelesen', files.length >= 12, `${files.length}`);
    return [...new Set([...files, ...Vergleich.extra])];
  }

  fetch(port, secure, method, path) {
    return new Promise((done, fail) => {
      const client = secure ? https : http;
      const request = client.request({ host: '127.0.0.1', port, method, path, agent: false, rejectUnauthorized: false, headers: { host: 'vergleich' } }, (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => done({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }));
        response.on('error', fail);
      });
      request.setTimeout(10000, () => request.destroy(new Error('Zeitüberschreitung')));
      request.on('error', fail);
      request.end();
    });
  }

  handshake(port, options) {
    return new Promise((done) => {
      const socket = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false, ...options });
      socket.setTimeout(10000, () => socket.destroy(new Error('Zeitüberschreitung')));
      socket.once('secureConnect', () => { const result = { version: socket.getProtocol(), protocol: socket.alpnProtocol, certificate: socket.getPeerCertificate().fingerprint256 }; socket.destroy(); done(result); });
      socket.once('error', (error) => done({ error: error.code ?? error.message }));
    });
  }

  plain(port) {
    return new Promise((done) => {
      const socket = net.connect(port, '127.0.0.1');
      let received = '';
      socket.setTimeout(10000, () => { socket.destroy(); done({ received, timeout: true }); });
      socket.on('connect', () => socket.write('GET / HTTP/1.1\r\nHost: vergleich\r\nConnection: close\r\n\r\n'));
      socket.on('data', (chunk) => { received += chunk.toString('latin1'); });
      socket.on('error', () => {});
      socket.on('close', () => done({ received, timeout: false }));
    });
  }

  async transport() {
    const python = await this.handshake(Vergleich.pythonPort, { ALPNProtocols: ['http/1.1'] });
    const rust = await this.handshake(Vergleich.rustPort, { ALPNProtocols: ['http/1.1'] });
    this.check('TLS: Handshake auf beiden Seiten', !python.error && !rust.error, `Python ${JSON.stringify(python)}, Rust ${JSON.stringify(rust)}`);
    this.check('TLS: gleiche Version ohne Einschränkung', python.version === rust.version && rust.version === 'TLSv1.3', `Python ${python.version}, Rust ${rust.version}`);
    const pythonTwelve = await this.handshake(Vergleich.pythonPort, { maxVersion: 'TLSv1.2' });
    const rustTwelve = await this.handshake(Vergleich.rustPort, { maxVersion: 'TLSv1.2' });
    this.check('TLS: Version 1.2 wird angenommen', pythonTwelve.version === 'TLSv1.2' && rustTwelve.version === 'TLSv1.2', `Python ${JSON.stringify(pythonTwelve)}, Rust ${JSON.stringify(rustTwelve)}`);
    const pythonOld = await this.handshake(Vergleich.pythonPort, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
    const rustOld = await this.handshake(Vergleich.rustPort, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' });
    this.check('TLS: Versionen unter 1.2 werden abgelehnt', Boolean(pythonOld.error) && Boolean(rustOld.error), `Python ${JSON.stringify(pythonOld)}, Rust ${JSON.stringify(rustOld)}`);
    const pythonPlain = await this.plain(Vergleich.pythonPort);
    const rustPlain = await this.plain(Vergleich.rustPort);
    this.check('TLS: Klartext bekommt keine HTTP-Antwort', !pythonPlain.received.startsWith('HTTP/') && !rustPlain.received.startsWith('HTTP/') && !rustPlain.timeout, `Python ${JSON.stringify(pythonPlain)}, Rust ${JSON.stringify(rustPlain)}`);
    const nach = await this.fetch(Vergleich.rustPort, true, 'GET', '/app.js');
    this.check('TLS: Seite antwortet nach abgelehnten Verbindungen weiter', nach.status === 200);
    const again = await this.handshake(Vergleich.rustPort, {});
    this.check('TLS: Zertifikat bleibt zwischen Verbindungen gleich', again.certificate === rust.certificate, `${again.certificate} gegen ${rust.certificate}`);
  }

  visible(headers) {
    return Object.fromEntries(Object.entries(headers).filter(([name]) => !Vergleich.ignored.has(name)).sort(([a], [b]) => (a < b ? -1 : 1)));
  }

  async compare(path, method) {
    const label = `${method} ${path}`;
    const python = await this.fetch(Vergleich.pythonPort, true, method, path);
    const rust = await this.fetch(Vergleich.rustPort, true, method, path);
    this.check(`${label}: Status`, python.status === rust.status, `Python ${python.status}, Rust ${rust.status}`);
    const left = JSON.stringify(this.visible(python.headers));
    const right = JSON.stringify(this.visible(rust.headers));
    this.check(`${label}: Köpfe`, left === right, `\n  Python ${left}\n  Rust   ${right}`);
    if (path === '/tower-ca.crt' && method === 'GET') {
      const own = [['python-tls', python], ['rust-tls', rust]].every(([folder, answer]) => answer.body.equals(readFileSync(join(this.temp, folder, 'ca.crt'))) && answer.body.toString().startsWith('-----BEGIN CERTIFICATE-----'));
      this.check(`${label}: Inhalt ist die eigene Stelle jeder Seite`, own);
    } else if (path !== '/tower-ca.crt') {
      this.check(`${label}: Inhalt`, python.body.equals(rust.body), `Python ${python.body.length} Bytes, Rust ${rust.body.length} Bytes`);
    }
    this.check(`${label}: Content-Length stimmt`, Number(rust.headers['content-length']) === (method === 'HEAD' ? Number(python.headers['content-length']) : rust.body.length));
    if (method === 'HEAD') this.check(`${label}: HEAD ohne Inhalt`, python.body.length === 0 && rust.body.length === 0);
    return rust;
  }

  static volatileTower = ['laeuft', 'last', 'ram', 'daten', 'ssd'];

  parse(body) {
    return JSON.parse(body.toString(), (key, value, context) => (typeof value === 'number' ? `Zahl:${context.source}` : value));
  }

  unify(status, wurzel) {
    const copy = JSON.parse(JSON.stringify(status).replaceAll(wurzel, '<wurzel>'));
    copy.stand = '~';
    for (const name of Vergleich.volatileTower) copy.tower[name] = '~';
    copy.tower.messung = '~';
    copy.tower.dienste = copy.tower.dienste.map((dienst) => dienst.titel);
    copy.ki.arbeitet_gerade = '~';
    if (copy.gesamt?.quelle === 'Tower') copy.gesamt.stand = '~';
    return copy;
  }

  async status() {
    const python = await this.fetch(Vergleich.pythonPort, true, 'GET', '/api/status');
    const rust = await this.fetch(Vergleich.rustPort, true, 'GET', '/api/status');
    this.check('/api/status: beide Seiten antworten mit 200', python.status === 200 && rust.status === 200, `Python ${python.status} ${python.body.toString().slice(0, 300)}, Rust ${rust.status} ${rust.body.toString().slice(0, 300)}`);
    if (python.status !== 200 || rust.status !== 200) return;
    for (const name of ['content-type', 'cache-control', 'content-security-policy', 'x-frame-options']) this.check(`/api/status: Kopf ${name}`, python.headers[name] === rust.headers[name], `Python ${python.headers[name]}, Rust ${rust.headers[name]}`);
    const links = this.parse(python.body);
    const rechts = this.parse(rust.body);
    const keys = Object.keys(rechts);
    this.check('/api/status: Rust liefert alle Schlüssel in der Reihenfolge von Python', JSON.stringify(keys) === JSON.stringify(Object.keys(links)) && keys.length === 11, `Python ${Object.keys(links)}, Rust ${keys}`);
    this.check('/api/status: ki endet mit dem Verlauf wie in Python', JSON.stringify(Object.keys(links.ki)) === JSON.stringify(Object.keys(rechts.ki)) && Object.keys(rechts.ki).at(-1) === 'verlauf', `Python ${Object.keys(links.ki)}, Rust ${Object.keys(rechts.ki)}`);
    this.check('/api/status: Beispiel trägt Tagebuch, Gespräch, Verlauf, Tresor und Anweisungen', rechts.tagebuch.length > 0 && rechts.gespraech.length > 0 && rechts.ki.verlauf.schritte.length > 0 && rechts.tresor.console.schluessel.length > 0 && rechts.anweisungen.length > 0);
    const left = this.unify(links, this.wurzel.python);
    const right = this.unify(rechts, this.wurzel.rust);
    for (const name of new Set([...Object.keys(links), ...keys])) {
      const eins = JSON.stringify(left[name]);
      const zwei = JSON.stringify(right[name]);
      this.check(`/api/status: ${name}`, eins === zwei, `\n  Python ${eins.slice(0, 1500)}\n  Rust   ${zwei.slice(0, 1500)}`);
    }
    const zahlen = JSON.stringify(right.projekte);
    this.check('/api/status: Zahlenformat bleibt erhalten (Ganzzahl und Kommazahl)', zahlen.includes('"Zahl:0.0"') && zahlen.includes('"Zahl:7"'));
    const head = await this.fetch(Vergleich.rustPort, true, 'HEAD', '/api/status');
    this.check('/api/status: HEAD ohne Inhalt, Länge wie GET', head.status === 200 && head.body.length === 0 && Number(head.headers['content-length']) === rust.body.length);
  }

  stream(port) {
    return new Promise((done, fail) => {
      let settled = false;
      const finish = (action, value) => { if (!settled) { settled = true; action(value); } };
      const request = https.request({ host: '127.0.0.1', port, method: 'GET', path: '/api/live', agent: false, rejectUnauthorized: false, headers: { host: 'vergleich' } }, (response) => {
        let text = '';
        const result = () => finish(done, { status: response.statusCode, headers: response.headers, text, close: () => request.destroy() });
        response.setEncoding('utf8');
        response.on('error', () => {});
        response.on('data', (chunk) => {
          text += chunk;
          if (response.statusCode === 200 && text.includes('event: neu\ndata: ') && text.endsWith('\n\n')) result();
        });
        response.on('end', result);
      });
      request.setTimeout(10000, () => request.destroy(new Error('Zeitüberschreitung')));
      request.on('error', (error) => finish(fail, error));
      request.end();
    });
  }

  async liveChannel() {
    for (const path of ['/api/live/x', '/api/live/x?a=b']) for (const method of ['GET', 'HEAD']) await this.compare(path, method);
    await this.compare('/api/live', 'HEAD');
    const open = { python: [], rust: [] };
    const ports = { python: Vergleich.pythonPort, rust: Vergleich.rustPort };
    const first = {};
    for (const side of Object.keys(ports)) {
      for (let count = 0; count < 16; count += 1) open[side].push(await this.stream(ports[side]));
      first[side] = open[side][0];
      this.check(`/api/live ${side}: 16 Hörer bekommen 200`, open[side].every((answer) => answer.status === 200), open[side].map((answer) => answer.status).join(','));
    }
    this.check('/api/live: Status gleich', first.python.status === first.rust.status && first.rust.status === 200);
    const left = JSON.stringify(this.visible(first.python.headers));
    const right = JSON.stringify(this.visible(first.rust.headers));
    this.check('/api/live: Köpfe gleich', left === right, `\n  Python ${left}\n  Rust   ${right}`);
    this.check('/api/live: Content-Type ist text/event-stream ohne Länge', first.rust.headers['content-type'] === 'text/event-stream' && first.rust.headers['content-length'] === undefined && first.rust.headers['cache-control'] === 'no-store');
    this.check('/api/live: erste Ereignisse gleich', first.python.text === first.rust.text && first.rust.text === 'retry: 3000\n\nevent: neu\ndata: 1\n\n', `Python ${JSON.stringify(first.python.text)}, Rust ${JSON.stringify(first.rust.text)}`);
    const busy = {};
    for (const side of Object.keys(ports)) busy[side] = await this.stream(ports[side]);
    this.check('/api/live: der 17. Hörer bekommt 503 auf beiden Seiten', busy.python.status === 503 && busy.rust.status === 503, `Python ${busy.python.status}, Rust ${busy.rust.status}`);
    this.check('/api/live: 503 mit gleichen Köpfen und gleichem Fehlerformat', JSON.stringify(this.visible(busy.python.headers)) === JSON.stringify(this.visible(busy.rust.headers)) && busy.python.text === busy.rust.text && busy.rust.text === '{"error": {"code": "busy", "message": "Zu viele Live-Verbindungen."}}', `Python ${JSON.stringify(busy.python.text)}, Rust ${JSON.stringify(busy.rust.text)}`);
    for (const answer of open.rust) answer.close();
    let again = busy.rust;
    for (let attempt = 0; attempt < 30 && again.status !== 200; attempt += 1) {
      await new Promise((done) => setTimeout(done, 100));
      again = await this.stream(Vergleich.rustPort);
    }
    this.check('/api/live Rust: abgebrochene Hörer werden abgemeldet, der nächste bekommt 200', again.status === 200, `${again.status}`);
    again.close();
    for (const answer of open.python) answer.close();
  }

  origin() {
    try {
      const settings = JSON.parse(readFileSync(join(this.wurzel.rust, 'etc', 'werft', 'einstellungen.json'), 'utf8'));
      return `https://${settings.adresse}`;
    } catch (error) {
      throw new Error(`Einstellungen des Beispielbaums nicht lesbar: ${error.message}`);
    }
  }

  post(port, path, headers, body, localAddress) {
    return new Promise((done) => {
      const request = https.request({ host: '127.0.0.1', port, method: 'POST', path, agent: false, rejectUnauthorized: false, localAddress, headers: { host: 'vergleich', 'content-length': String(Buffer.byteLength(body)), ...headers } }, (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => done({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks) }));
        response.on('error', (error) => done({ error: error.code ?? error.message }));
      });
      request.setTimeout(10000, () => request.destroy(new Error('Zeitüberschreitung')));
      request.on('error', (error) => done({ error: error.code ?? error.message }));
      request.end(body);
    });
  }

  async rejections() {
    const origin = this.origin();
    const json = { 'content-type': 'application/json' };
    const good = { origin, ...json };
    const big = JSON.stringify({ projekt: 'beispiel', text: 'x'.repeat(131100) });
    const cases = [
      ['Tower-Adresse', '/api/auftrag', good, '{}', '127.0.0.1'],
      ['Tower-Adresse, unbekannter Pfad', '/api/gibtsnicht', good, '{}', '127.0.0.1'],
      ['ohne Origin', '/api/moment', json, '{}'],
      ['fremde Origin', '/api/moment', { origin: 'https://fremd.example', ...json }, '{}'],
      ['Origin mit Port', '/api/moment', { origin: `${origin}:443`, ...json }, '{}'],
      ['cross-site', '/api/moment', { ...good, 'sec-fetch-site': 'cross-site' }, '{}'],
      ['same-site', '/api/moment', { ...good, 'sec-fetch-site': 'same-site' }, '{}'],
      ['fremde Origin, unbekannter Pfad', '/api/gibtsnicht', { origin: 'https://fremd.example', ...json }, '{}'],
      ['ohne Inhaltstyp', '/api/moment', { origin }, '{}'],
      ['Text statt JSON', '/api/moment', { origin, 'content-type': 'text/plain' }, '{}'],
      ['Großschreibung im Inhaltstyp', '/api/moment', { origin, 'content-type': 'Application/JSON' }, '{}'],
      ['leerer Inhalt', '/api/moment', good, ''],
      ['unlesbares JSON', '/api/moment', good, '{'],
      ['Liste statt Objekt', '/api/moment', good, '[]'],
      ['null statt Objekt', '/api/moment', good, 'null'],
      ['Zahl statt Objekt', '/api/moment', good, '5'],
      ['Text statt Objekt', '/api/moment', good, '"text"'],
      ['unbekannter Pfad', '/api/gibtsnicht', good, '{}'],
      ['Pfad mit Schrägstrich am Ende', '/api/auftrag/', good, '{}'],
      ['doppelter Schrägstrich vorn', '//api/auftrag', good, '{}'],
      ['Pfad der Statusseite', '/api/status', good, '{}'],
      ['Auftrag ohne Projekt', '/api/auftrag', good, '{"text": "Baue den Kern der Seite"}'],
      ['Auftrag, unbekanntes Projekt', '/api/auftrag', good, '{"projekt": "fremd", "text": "Baue den Kern der Seite"}'],
      ['Auftrag, Projekt kein Text', '/api/auftrag', good, '{"projekt": 5, "text": "Baue den Kern der Seite"}'],
      ['Auftrag, Text zu kurz', '/api/auftrag', good, '{"projekt": "beispiel", "text": "kurz"}'],
      ['Auftrag, Text zu lang', '/api/auftrag', good, JSON.stringify({ projekt: 'beispiel', text: 'x'.repeat(2001) })],
      ['Abbrechen, unbekanntes Projekt', '/api/auftrag/abbrechen', good, '{"projekt": "fremd"}'],
      ['Bauen, falsche Art', '/api/auftrag/bauen', good, '{"projekt": "beispiel", "art": "bauen"}'],
      ['Verwerfen, unbekanntes Projekt', '/api/auftrag/verwerfen', good, '{"projekt": "fremd", "art": "auftrag-verwerfen"}'],
      ['Regeln, falsche Art', '/api/regeln', good, '{"projekt": "beispiel", "art": "regeln-helfen", "text": "x"}'],
      ['Regeln, unbekanntes Projekt', '/api/regeln/uebernehmen', good, '{"projekt": "fremd", "art": "regeln-uebernehmen"}'],
      ['Regeln speichern, zu kurz', '/api/regeln/speichern', good, '{"projekt": "beispiel", "art": "regeln-speichern", "text": "kurz"}'],
      ['Regeln, zu lang', '/api/regeln', good, JSON.stringify({ projekt: 'beispiel', art: 'regeln', text: 'y'.repeat(60001) })],
      ['Regeln ordnen, zu lang', '/api/regeln/ordnen', good, JSON.stringify({ projekt: 'beispiel', art: 'regeln-ordnen', text: 'y'.repeat(60001) })],
      ['Regeln auslagern, unbekanntes Projekt', '/api/regeln/auslagern', good, '{"projekt": "fremd", "art": "regeln-auslagern"}'],
      ['Moment, unbekanntes Projekt', '/api/moment', good, '{}'],
      ['Roadmap, falsche Art', '/api/roadmap', good, '{"projekt": "beispiel", "art": "chronik2"}'],
      ['Chronik, unbekanntes Projekt', '/api/chronik', good, '{"projekt": "fremd", "art": "chronik"}'],
      ['Aktion, falsche Art', '/api/aktion', good, '{"projekt": "beispiel", "art": "loeschen"}'],
      ['Aktion, unbekanntes Projekt', '/api/aktion', good, '{"projekt": "fremd", "art": "pruefen"}'],
      ['Anweisung, zu kurz', '/api/anweisung', good, '{"text": "ab"}'],
      ['Anweisung, zu lang', '/api/anweisung', good, JSON.stringify({ text: 'z'.repeat(501) })],
      ['Anweisung löschen, unbekannte Kennung', '/api/anweisung/loeschen', good, '{"id": "gibtsnicht"}'],
      ['Entscheidung, unbekannte Art', '/api/entscheidung', good, '{}'],
      ['Entscheidung, veralteter Vorschlag', '/api/entscheidung', good, '{"art": "freigeben", "projekt": "beispiel", "sha": "nicht-der-stand"}'],
      ['Entscheidung, unbekanntes Projekt', '/api/entscheidung', good, '{"art": "freigeben", "projekt": "fremd", "sha": "x"}'],
      ['Neues Gespräch, fremde Origin', '/api/chat/neu', { origin: 'https://fremd.example', ...json }, '{}'],
      ['Regeln verwerfen, unbekanntes Projekt', '/api/regeln/verwerfen', good, '{"projekt": "fremd", "art": "regeln-verwerfen"}'],
      ['Chat, ohne Frage', '/api/chat', good, '{}'],
      ['Chat, Frage nur Leerzeichen', '/api/chat', good, '{"text": "   "}'],
      ['Chat, Frage zu lang', '/api/chat', good, JSON.stringify({ text: 'f'.repeat(2001) })],
      ['Regelhilfe, unbekanntes Projekt', '/api/regeln/helfer', good, '{"projekt": "fremd", "text": "Hallo"}'],
      ['Regelhilfe, ohne Projekt', '/api/regeln/helfer', good, '{"text": "Hallo"}'],
      ['Regelhilfe, ohne Nachricht', '/api/regeln/helfer', good, '{"projekt": "beispiel"}'],
      ['Regelhilfe, Nachricht zu lang', '/api/regeln/helfer', good, JSON.stringify({ projekt: 'beispiel', text: 'x'.repeat(1001) })],
      ['Tresor, unbekannte Art', '/api/tresor', good, JSON.stringify({ projekt: 'beispiel', art: 'gibts-nicht', wert: 'w'.repeat(20) })],
      ['Tresor, unbekannter Platz', '/api/tresor', good, JSON.stringify({ projekt: 'fremd', art: 'github-token', wert: 'w'.repeat(20) })],
      ['Tresor, Admin-Schlüssel an einem Projekt', '/api/tresor', good, JSON.stringify({ projekt: 'beispiel', art: 'admin-key', wert: 'w'.repeat(20) })],
      ['Tresor, Wert zu kurz', '/api/tresor', good, '{"projekt": "beispiel", "art": "github-token", "wert": "kurz"}'],
      ['Tresor, Wert mit Leerzeichen', '/api/tresor', good, JSON.stringify({ projekt: 'beispiel', art: 'github-token', wert: `${'a'.repeat(15)} ${'b'.repeat(15)}` })],
      ['Projekt anlegen, Name zu kurz', '/api/projekt', good, '{"titel": "x", "github": "a/neu", "budget": 10}'],
      ['Projekt anlegen, Repo falsch', '/api/projekt', good, '{"titel": "Neu", "github": "ohne-schraegstrich", "budget": 10}'],
      ['Projekt anlegen, Budget falsch', '/api/projekt', good, '{"titel": "Neu", "github": "a/neu", "budget": 0}'],
      ['Projekt anlegen, Budget fehlt', '/api/projekt', good, '{"titel": "Neu", "github": "a/neu"}'],
      ['Projekt anlegen, Token falsch', '/api/projekt', good, '{"titel": "Neu", "github": "a/neu", "budget": 10, "schluessel": {"github-token": "kurz"}}'],
      ['Projekt entfernen, unbekanntes Projekt', '/api/projekt/entfernen', good, '{"projekt": "fremd", "bestaetigung": "Beispiel"}'],
      ['Projekt entfernen, Name falsch', '/api/projekt/entfernen', good, '{"projekt": "beispiel", "bestaetigung": "falsch"}'],
      ['Projekt prüfen, unbekannte Art', '/api/projekt/pruefen', good, '{"art": "gibts-nicht", "wert": "x"}'],
      ['Projekt prüfen, Wert zu kurz', '/api/projekt/pruefen', good, '{"art": "github-token", "wert": "kurz"}'],
      ['Projekt prüfen, crates-Token ohne cio', '/api/projekt/pruefen', good, JSON.stringify({ art: 'crates-token', wert: 'x'.repeat(30) })],
      ['Projekt prüfen, crates-Token mit cio', '/api/projekt/pruefen', good, JSON.stringify({ art: 'crates-token', wert: `cio${'x'.repeat(30)}` })],
      ['Projekt prüfen, Repo falsch', '/api/projekt/pruefen', good, JSON.stringify({ art: 'github-token', wert: 'g'.repeat(30), github: 'kein-repo' })],
      ['Projekt prüfen, Nachprüfen an falschem Platz', '/api/projekt/pruefen', good, '{"art": "admin-key", "projekt": "beispiel"}'],
      ['Projekt ändern, unbekanntes Projekt', '/api/projekt/aendern', good, '{"projekt": "fremd", "titel": "Ab", "budget": 5}'],
      ['Projekt ändern, Name zu kurz', '/api/projekt/aendern', good, '{"projekt": "beispiel", "titel": "a", "budget": 5}'],
      ['Projekt ändern, Budget falsch', '/api/projekt/aendern', good, '{"projekt": "beispiel", "titel": "Ab", "budget": "abc"}'],
      ['Projekt ändern, Token falsch', '/api/projekt/aendern', good, '{"projekt": "beispiel", "titel": "Ab", "budget": 5, "schluessel": {"crates-token": "kurz"}}'],
      ['Budget, unbekanntes Konto', '/api/budget', good, '{"konto": "fremd", "budget": 5}'],
      ['Budget, Betrag falsch', '/api/budget', good, '{"konto": "beispiel", "budget": 0}'],
      ['Budget, Teilung falsch', '/api/budget', good, '{"konto": "beispiel", "budget": 5, "teilung": "jahr"}'],
      ['Budget, Chat ohne Betrag', '/api/budget', good, '{"konto": "chat"}'],
      ['Gesamtbudget, keine Zahl', '/api/budget', good, '{"konto": "gesamt", "budget": "abc"}'],
      ['Gesamtbudget, zu klein', '/api/budget', good, '{"konto": "gesamt", "budget": 0}'],
      ['Gesamtbudget, zu groß', '/api/budget', good, '{"konto": "gesamt", "budget": 10000.01}'],
      ['Gesamtbudget, Reset-Tag falsch', '/api/budget', good, '{"konto": "gesamt", "budget": 100, "tag": 29, "uhrzeit": "08:30"}'],
      ['Gesamtbudget, Reset-Uhrzeit falsch', '/api/budget', good, '{"konto": "gesamt", "budget": 100, "tag": 5, "uhrzeit": "24:00"}'],
      ['Gesamtbudget, Reset-Tag keine Ganzzahl', '/api/budget', good, '{"konto": "gesamt", "budget": 100, "tag": 5.0, "uhrzeit": "08:30"}']
    ];
    const python = readFileSync(join(Vergleich.root, 'strecke', 'strecke.py'), 'utf8');
    const table = python.slice(python.indexOf('self.routen = {'));
    const routes = [...table.slice(0, table.indexOf('        }\n')).matchAll(/"(\/api\/[^"]+)": \("/g)].map((match) => match[1]);
    const covered = new Set(cases.map(([, path]) => path));
    this.check('Jede Route der Python-Seite hat mindestens einen Vergleich', routes.length >= 26 && routes.every((route) => covered.has(route)), `nicht abgedeckt: ${routes.filter((route) => !covered.has(route))}`);
    let spoof = true;
    for (const [label, path, headers, body, from] of cases) {
      const address = from ?? '127.0.0.2';
      let python = await this.post(Vergleich.pythonPort, path, headers, body, address);
      let rust = await this.post(Vergleich.rustPort, path, headers, body, address);
      if (python.error === 'EADDRNOTAVAIL' || rust.error === 'EADDRNOTAVAIL') {
        spoof = false;
        python = await this.post(Vergleich.pythonPort, path, headers, body, undefined);
        rust = await this.post(Vergleich.rustPort, path, headers, body, undefined);
      }
      const name = `POST ${path} (${label})`;
      this.check(`${name}: beide Seiten antworten`, !python.error && !rust.error, `Python ${python.error}, Rust ${rust.error}`);
      if (python.error || rust.error) continue;
      this.check(`${name}: Status`, python.status === rust.status, `Python ${python.status}, Rust ${rust.status}`);
      this.check(`${name}: Inhalt`, python.body.equals(rust.body), `\n  Python ${python.body.toString()}\n  Rust   ${rust.body.toString()}`);
      const left = JSON.stringify(this.visible(python.headers));
      const right = JSON.stringify(this.visible(rust.headers));
      this.check(`${name}: Köpfe`, left === right, `\n  Python ${left}\n  Rust   ${right}`);
      this.check(`${name}: Content-Length stimmt`, Number(rust.headers['content-length']) === rust.body.length);
    }
    const oversize = [await this.post(Vergleich.pythonPort, '/api/auftrag', good, big, '127.0.0.2'), await this.post(Vergleich.rustPort, '/api/auftrag', good, big, '127.0.0.2')];
    this.check('POST über 131072 Bytes: beide Seiten antworten', oversize.every((answer) => !answer.error), oversize.map((answer) => answer.status ?? answer.error).join(', '));
    if (oversize.every((answer) => !answer.error)) {
      this.check('POST über 131072 Bytes: Status 413 auf beiden Seiten', oversize.every((answer) => answer.status === 413), oversize.map((answer) => answer.status).join(', '));
      this.check('POST über 131072 Bytes: gleicher Inhalt', oversize[0].body.equals(oversize[1].body), `\n  Python ${oversize[0].body}\n  Rust   ${oversize[1].body}`);
      this.check('POST über 131072 Bytes: gleiche Köpfe', JSON.stringify(this.visible(oversize[0].headers)) === JSON.stringify(this.visible(oversize[1].headers)));
    }
    const tief = await this.post(Vergleich.pythonPort, '/api/gibtsnicht', good, '{}', '127.0.0.2');
    this.check('Ablehnungen erreichen die tieferen Regeln (127.0.0.2 liegt im Heimnetz des Beispielbaums)', spoof && tief.status === 404, `Absender 127.0.0.2 ${spoof ? '' : 'nicht verfügbar, '}Status ${tief.status}`);
  }

  static written = ['srv/auftrag', 'srv/seite', 'srv/pruef/strecke', 'srv/pruef/projekte'];
  static idPattern = /"id": "[0-9a-f]{10}"/g;
  static timePattern = /"zeit": [0-9.]+/g;

  capture(wurzel) {
    const files = new Map();
    const walk = (relative) => {
      if (!existsSync(join(wurzel, relative))) return;
      for (const entry of readdirSync(join(wurzel, relative), { withFileTypes: true })) {
        const inner = `${relative}/${entry.name}`;
        if (entry.isDirectory()) walk(inner);
        else if (entry.isFile() && !entry.name.endsWith('.lock')) files.set(inner, readFileSync(join(wurzel, inner), 'utf8'));
      }
    };
    for (const folder of Vergleich.written) walk(folder);
    return files;
  }

  known() {
    this.base ??= new Set([...this.capture(join(Vergleich.root, 'tests', 'beispiele', 'lage', 'wurzel')).values()].flatMap((text) => text.match(Vergleich.idPattern) ?? []));
    return this.base;
  }

  unifyText(text, known, wurzel = '') {
    const plain = wurzel ? text.replaceAll(wurzel, '<wurzel>') : text;
    return plain.replace(Vergleich.timePattern, '"zeit": "~"').replace(Vergleich.idPattern, (match) => (known.has(match) ? match : '"id": "<neu>"'));
  }

  changed(before, after, wurzel) {
    const known = this.known();
    const result = {};
    const letters = {};
    const sorted = (list) => list.sort(([a], [b]) => (a < b ? -1 : 1));
    for (const [path, text] of sorted([...after.entries()])) {
      if (before.get(path) === text) continue;
      const key = path.replace(Vergleich.letterPattern, '/<brief>.json');
      if (key === path) result[key] = this.unifyText(text, known, wurzel);
      else (letters[key] ??= []).push(this.unifyText(text, known, wurzel));
    }
    for (const path of [...before.keys()].sort()) if (!after.has(path)) result[path.replace(Vergleich.letterPattern, '/<brief>.json')] = null;
    for (const [key, texts] of Object.entries(letters)) result[key] = texts.length === 1 ? texts[0] : `${texts.length} Briefe:\n${texts.sort().join('\n')}`;
    return result;
  }

  static letterPattern = /\/[0-9]{8}-[0-9]{6}-[0-9]+-[0-9]+\.json$/;

  patch(file, change) {
    for (const side of ['python', 'rust']) {
      const path = join(this.wurzel[side], file);
      const data = JSON.parse(readFileSync(path, 'utf8'));
      change(data);
      writeFileSync(path, JSON.stringify(data, null, 1));
    }
  }

  jobStatus(status, time) {
    this.patch('srv/pruef/strecke/zustand.json', (data) => {
      data.beispiel.auftrag.status = status;
      data.beispiel.auftrag.zeit = time ?? data.beispiel.auftrag.zeit;
    });
  }

  releaseStatus(status) {
    this.patch('srv/auftrag/stand.json', (data) => { data.beispiel.status = status; });
  }

  async jobs(good) {
    const now = Date.now() / 1000;
    const job = (art, extra = {}) => JSON.stringify({ projekt: 'beispiel', art, ...extra });
    const order = (text) => JSON.stringify({ projekt: 'beispiel', text });
    const letters = async (label, path, body, expected) => {
      const result = await this.write(label, path, good, body);
      const rust = Object.keys(result.files?.rust ?? {});
      this.check(`Schreibweg ${path} (${label}): Brief eingeworfen = ${expected}`, rust.some((file) => file.includes('/<brief>.json')) === expected, rust.join(', '));
      return result;
    };
    await letters('auftrag geben, nichts läuft', '/api/auftrag', order('  Baue den Kern der Seite  '), true);
    await letters('auftrag geben, Text mit Umlauten und Zeilenumbruch', '/api/auftrag', order('Bäue\nden Kërn der Seite 🚢'), true);
    await letters('auftrag geben, Text auf 160 Zeichen gekürzt im Tagebuch', '/api/auftrag', order('Baue Teil A. '.repeat(20)), true);
    await letters('auftrag abbrechen', '/api/auftrag/abbrechen', '{"projekt": "beispiel"}', true);
    await letters('auftrag bauen, ohne Einschätzung', '/api/auftrag/bauen', job('auftrag-bauen'), false);
    await letters('auftrag verwerfen, ohne Einschätzung', '/api/auftrag/verwerfen', job('auftrag-verwerfen'), false);
    for (const status of ['neu', 'baut', 'veröffentlicht gerade', 'pausiert']) {
      this.jobStatus(status);
      await letters(`auftrag geben, Status ${status} läuft schon`, '/api/auftrag', order('Baue den Kern der Seite'), false);
      await letters(`auftrag bauen, Status ${status}`, '/api/auftrag/bauen', job('auftrag-bauen'), false);
    }
    this.jobStatus('prüft', now);
    await letters('auftrag geben, Einschätzung läuft noch', '/api/auftrag', order('Baue den Kern der Seite'), false);
    this.jobStatus('prüft', now - 60 * 60);
    await letters('auftrag geben, Einschätzung hängt seit einer Stunde', '/api/auftrag', order('Baue den Kern der Seite'), true);
    this.jobStatus('prüft', now - 49 * 60);
    await letters('auftrag geben, Einschätzung nach 49 Minuten', '/api/auftrag', order('Baue den Kern der Seite'), false);
    this.jobStatus('prüft', now - 51 * 60);
    await letters('auftrag geben, Einschätzung nach 51 Minuten', '/api/auftrag', order('Baue den Kern der Seite'), true);
    await letters('auftrag bauen, Einschätzung läuft noch', '/api/auftrag/bauen', job('auftrag-bauen'), false);
    this.jobStatus('eingeschätzt');
    await letters('auftrag geben, Einschätzung wartet', '/api/auftrag', order('Baue den Kern der Seite'), true);
    await letters('auftrag bauen', '/api/auftrag/bauen', job('auftrag-bauen'), true);
    await letters('auftrag bauen mit Regeländerung', '/api/auftrag/bauen', job('auftrag-bauen', { regeln: true }), true);
    await letters('auftrag bauen, Regeln leerer Text', '/api/auftrag/bauen', job('auftrag-bauen', { regeln: '' }), true);
    await letters('auftrag bauen, Regeln Text', '/api/auftrag/bauen', job('auftrag-bauen', { regeln: 'ja' }), true);
    await letters('auftrag verwerfen', '/api/auftrag/verwerfen', job('auftrag-verwerfen'), true);
    await letters('auftrag verwerfen mit Regeln', '/api/auftrag/verwerfen', job('auftrag-verwerfen', { regeln: true }), true);
    await letters('auftrag abbrechen, Einschätzung wartet', '/api/auftrag/abbrechen', '{"projekt": "beispiel"}', true);
    await letters('auftrag bauen, Art verwerfen am falschen Pfad', '/api/auftrag/bauen', job('auftrag-verwerfen'), true);
    await letters('auftrag bauen, Projekt kein Text', '/api/auftrag/bauen', JSON.stringify({ projekt: 5, art: 'auftrag-bauen' }), false);
    this.jobStatus('veröffentlicht');
    const sha = 'abc1234';
    const decide = (art, extra = {}) => JSON.stringify({ art, projekt: 'beispiel', sha, ...extra });
    await letters('freigabe freigeben', '/api/entscheidung', decide('freigeben'), true);
    await letters('freigabe ablehnen mit Grund', '/api/entscheidung', decide('ablehnen', { grund: '  zu groß  ' }), true);
    await letters('freigabe ablehnen, Grund auf 2000 Zeichen gekürzt', '/api/entscheidung', decide('ablehnen', { grund: 'h'.repeat(2500) }), true);
    await letters('freigabe verwerfen, wartet', '/api/entscheidung', decide('verwerfen'), true);
    await letters('freigabe nochmal, es wartet nur', '/api/entscheidung', decide('nochmal'), false);
    await letters('freigabe freigeben, falscher Stand', '/api/entscheidung', decide('freigeben', { sha: 'anders' }), false);
    await letters('freigabe freigeben, Stand fehlt', '/api/entscheidung', JSON.stringify({ art: 'freigeben', projekt: 'beispiel' }), false);
    await letters('freigabe, Projekt ohne Eintrag', '/api/entscheidung', decide('freigeben', { projekt: 'oelmuehle' }), false);
    await letters('freigabe, Art keine Zeichenkette', '/api/entscheidung', JSON.stringify({ art: 5, projekt: 'beispiel', sha }), false);
    await letters('freigabe, Grund keine Zeichenkette', '/api/entscheidung', decide('freigeben', { grund: 5 }), true);
    this.releaseStatus('frage');
    await letters('freigabe nochmal, Frage', '/api/entscheidung', decide('nochmal', { grund: 'bitte' }), true);
    await letters('freigabe verwerfen, Frage', '/api/entscheidung', decide('verwerfen'), true);
    await letters('freigabe freigeben, Frage', '/api/entscheidung', decide('freigeben'), false);
    await letters('freigabe ablehnen, Frage', '/api/entscheidung', decide('ablehnen'), false);
    for (const status of ['läuft', 'nacharbeit', 'veröffentlicht', 'gescheitert']) {
      this.releaseStatus(status);
      await letters(`freigabe freigeben, Status ${status}`, '/api/entscheidung', decide('freigeben'), false);
      await letters(`freigabe nochmal, Status ${status}`, '/api/entscheidung', decide('nochmal'), false);
      await letters(`freigabe verwerfen, Status ${status}`, '/api/entscheidung', decide('verwerfen'), false);
    }
  }

  proposal(status, text, age) {
    const regelwerk = 'srv/pruef/projekte/beispiel/CLAUDE.md';
    const proposal = 'srv/pruef/strecke/regeln/beispiel.json';
    const base = Date.now() / 1000 - 3600;
    for (const side of ['python', 'rust']) {
      const file = join(this.wurzel[side], proposal);
      if (status === null) { rmSync(file, { force: true }); continue; }
      writeFileSync(file, JSON.stringify({ zeit: 1796813000.0, text, status, hinweis: 'kürzer' }, null, 1));
      utimesSync(join(this.wurzel[side], regelwerk), base, base);
      utimesSync(file, base + age, base + age);
    }
  }

  async rules(good) {
    const rules = (art, extra = {}) => JSON.stringify({ projekt: 'beispiel', art, ...extra });
    const text = '# Neu\n\n## Verboten\n\n- Kein Raten.\n';
    const letters = async (label, path, body, expected) => {
      const result = await this.write(label, path, good, body);
      const rust = Object.keys(result.files?.rust ?? {});
      this.check(`Schreibweg ${path} (${label}): Brief eingeworfen = ${expected}`, rust.some((file) => file.includes('/<brief>.json')) === expected, rust.join(', '));
      this.check(`Schreibweg ${path} (${label}): Vorschlag und CLAUDE.md unberührt`, !rust.some((file) => file.endsWith('/regeln/beispiel.json') || file.endsWith('/CLAUDE.md')), rust.join(', '));
      return result;
    };
    const states = [['kein Vorschlag', null, 0], ['offener Vorschlag, neuer als die CLAUDE.md', 'vorschlag', 60], ['veralteter Vorschlag, älter als die CLAUDE.md', 'vorschlag', -60], ['Vorschlag läuft', 'läuft', 60], ['Vorschlag gescheitert', 'gescheitert', -60], ['Vorschlag ohne Text', 'vorschlag', 60]];
    for (const [index, [state, status, age]] of states.entries()) {
      this.proposal(status, index === 5 ? '' : text, age);
      await letters(`regeln verbessern, ${state}`, '/api/regeln', rules('regeln', { hinweis: '  Bitte kürzer, mit Ümlauten\nund Zeilenumbruch  ' }), true);
      await letters(`regeln übernehmen, ${state}`, '/api/regeln/uebernehmen', rules('regeln-uebernehmen'), true);
      await letters(`regeln übernehmen mit eigenem Text, ${state}`, '/api/regeln/uebernehmen', rules('regeln-uebernehmen', { text: `  ${text}  ` }), true);
      await letters(`regeln verwerfen, ${state}`, '/api/regeln/verwerfen', rules('regeln-verwerfen'), true);
      await letters(`regeln auslagern, ${state}`, '/api/regeln/auslagern', rules('regeln-auslagern'), true);
      await letters(`regeln ordnen, ${state}`, '/api/regeln/ordnen', rules('regeln-ordnen', { hinweis: 'wird überschrieben' }), true);
      await letters(`regeln speichern, ${state}`, '/api/regeln/speichern', rules('regeln-speichern', { text }), true);
    }
    this.proposal(null);
    await letters('regeln verbessern, Hinweis auf 2000 Zeichen gekürzt', '/api/regeln', rules('regeln', { hinweis: 'h'.repeat(2500) }), true);
    await letters('regeln verbessern, Hinweis kein Text', '/api/regeln', rules('regeln', { hinweis: 5 }), true);
    await letters('regeln verbessern, ohne Hinweis', '/api/regeln', rules('regeln'), true);
    await letters('regeln speichern, 19 Zeichen', '/api/regeln/speichern', rules('regeln-speichern', { text: 'x'.repeat(19) }), false);
    await letters('regeln speichern, 20 Zeichen', '/api/regeln/speichern', rules('regeln-speichern', { text: 'x'.repeat(20) }), true);
    await letters('regeln speichern, 19 Zeichen mit Leerraum', '/api/regeln/speichern', rules('regeln-speichern', { text: `  ${'x'.repeat(19)}  ` }), false);
    await letters('regeln speichern, 60000 Zeichen', '/api/regeln/speichern', rules('regeln-speichern', { text: 'x'.repeat(60000) }), true);
    await letters('regeln speichern, 60001 Zeichen', '/api/regeln/speichern', rules('regeln-speichern', { text: 'x'.repeat(60001) }), false);
    await letters('regeln übernehmen, 60001 Zeichen', '/api/regeln/uebernehmen', rules('regeln-uebernehmen', { text: 'x'.repeat(60001) }), false);
    await letters('regeln speichern, ohne Text', '/api/regeln/speichern', rules('regeln-speichern'), false);
    await letters('regeln speichern, Text null', '/api/regeln/speichern', rules('regeln-speichern', { text: null }), false);
    await letters('regeln verbessern, unbekanntes Projekt', '/api/regeln', JSON.stringify({ projekt: 'gibtsnicht', art: 'regeln' }), false);
    await letters('regeln verbessern, Projekt fehlt', '/api/regeln', JSON.stringify({ art: 'regeln' }), false);
    await letters('regeln verbessern, Projekt kein Text', '/api/regeln', JSON.stringify({ projekt: 5, art: 'regeln' }), false);
    await letters('regeln verbessern, falsche Art', '/api/regeln', rules('roadmap'), false);
    await letters('regeln verbessern, Art fehlt', '/api/regeln', JSON.stringify({ projekt: 'beispiel' }), false);
    await letters('regeln, Art einer anderen Route', '/api/regeln/verwerfen', rules('regeln-speichern', { text }), true);
  }

  async actions(good) {
    const one = (art, extra = {}) => JSON.stringify({ projekt: 'beispiel', art, ...extra });
    const letters = async (label, path, body, expected) => {
      const result = await this.write(label, path, good, body);
      const rust = Object.keys(result.files?.rust ?? {});
      this.check(`Schreibweg ${path} (${label}): Brief eingeworfen = ${expected}`, rust.some((file) => file.includes('/<brief>.json')) === expected, rust.join(', '));
      return result;
    };
    await letters('moment aufnehmen', '/api/moment', JSON.stringify({ projekt: 'beispiel' }), true);
    await letters('moment aufnehmen, Art ignoriert', '/api/moment', one('egal'), true);
    await letters('moment aufnehmen, unbekanntes Projekt', '/api/moment', JSON.stringify({ projekt: 'gibtsnicht' }), false);
    await letters('moment aufnehmen, Projekt fehlt', '/api/moment', '{}', false);
    await letters('moment aufnehmen, Projekt null', '/api/moment', '{"projekt": null}', false);
    await letters('roadmap pflegen', '/api/roadmap', one('roadmap'), true);
    await letters('roadmap pflegen, unbekanntes Projekt', '/api/roadmap', JSON.stringify({ projekt: 'gibtsnicht', art: 'roadmap' }), false);
    await letters('roadmap pflegen, Art der Nachbarroute', '/api/roadmap', one('chronik'), true);
    await letters('roadmap pflegen, falsche Art', '/api/roadmap', one('moment'), false);
    await letters('roadmap pflegen, Art fehlt', '/api/roadmap', JSON.stringify({ projekt: 'beispiel' }), false);
    await letters('chronik einrichten', '/api/chronik', one('chronik'), true);
    await letters('chronik einrichten, unbekanntes Projekt', '/api/chronik', JSON.stringify({ projekt: 'gibtsnicht', art: 'chronik' }), false);
    await letters('chronik einrichten, Art der Nachbarroute', '/api/chronik', one('roadmap'), true);
    await letters('chronik einrichten, falsche Art', '/api/chronik', one('moment'), false);
    await letters('chronik einrichten, Art kein Text', '/api/chronik', JSON.stringify({ projekt: 'beispiel', art: 7 }), false);
    await letters('aktion prüfen', '/api/aktion', one('pruefen'), true);
    await letters('aktion reparieren', '/api/aktion', one('reparieren'), true);
    await letters('aktion, unbekannte Art', '/api/aktion', one('veroeffentlichen'), false);
    await letters('aktion, Art fehlt', '/api/aktion', JSON.stringify({ projekt: 'beispiel' }), false);
    await letters('aktion, unbekanntes Projekt', '/api/aktion', JSON.stringify({ projekt: 'gibtsnicht', art: 'pruefen' }), false);
    await letters('aktion, Projekt fehlt', '/api/aktion', JSON.stringify({ art: 'pruefen' }), false);
    await letters('aktion, Art Liste', '/api/aktion', JSON.stringify({ projekt: 'beispiel', art: ['pruefen'] }), false);
  }

  accepted(path, label, result, expected) {
    const rust = result.answers?.rust;
    if (!rust || rust.error) return;
    const files = Object.keys(result.files?.rust ?? {});
    const name = `Schreibweg ${path} (${label})`;
    this.check(`${name}: angenommen = ${expected}`, (rust.status === 200) === expected, `Status ${rust.status} ${rust.body.toString()}`);
    this.check(`${name}: ${expected ? 'Tagebuch geschrieben' : 'abgelehnt ohne Dateiwirkung'}`, expected ? files.includes('srv/seite/tagebuch.jsonl') : files.length === 0, files.join(', '));
  }

  firstDifference(left, right) {
    const links = (left ?? '').split('\n');
    const rechts = (right ?? '').split('\n');
    const index = links.findIndex((zeile, nummer) => zeile !== rechts[nummer]);
    return index < 0 ? '(gleich)' : `Zeile ${index + 1}\n  Python ${JSON.stringify(links[index])}\n  Rust   ${JSON.stringify(rechts[index])}`;
  }

  secretText(label, length) {
    const value = `GEHEIM${label}`.padEnd(length, 'x');
    this.secrets.push(value);
    return value;
  }

  async keys(good) {
    const letters = async (label, body, expected) => {
      const result = await this.write(label, '/api/tresor', good, JSON.stringify(body));
      const rust = Object.keys(result.files?.rust ?? {});
      this.check(`Schreibweg /api/tresor (${label}): Brief eingeworfen = ${expected}`, rust.some((file) => file.includes('/<brief>.json')) === expected, rust.join(', '));
      return result;
    };
    const put = (art, projekt, wert) => ({ projekt, art, wert });
    await letters('projekt, github-token', put('github-token', 'beispiel', this.secretText('Gp', 40)), true);
    await letters('projekt, crates-token', put('crates-token', 'beispiel', this.secretText('Cp', 40)), true);
    await letters('projekt, anthropic-key', put('anthropic-key', 'beispiel', this.secretText('Ap', 40)), true);
    await letters('projekt Ölmühle, github-token', put('github-token', 'oelmuehle', this.secretText('Go', 40)), true);
    await letters('gemeinsam, github-token', put('github-token', '', this.secretText('Gg', 40)), true);
    await letters('gemeinsam, crates-token', put('crates-token', '', this.secretText('Cg', 40)), true);
    await letters('gemeinsam, anthropic-key', put('anthropic-key', '', this.secretText('Ag', 40)), true);
    await letters('gemeinsam, admin-key', put('admin-key', '', this.secretText('Mg', 40)), true);
    await letters('gemeinsam, Projekt fehlt', { art: 'github-token', wert: this.secretText('Gf', 40) }, true);
    await letters('gemeinsam, Projekt null', { projekt: null, art: 'github-token', wert: this.secretText('Gn', 40) }, true);
    await letters('Wert genau 20 Zeichen', put('github-token', '', this.secretText('G20', 20)), true);
    await letters('Wert 19 Zeichen', put('github-token', '', this.secretText('G19', 19)), false);
    await letters('Wert genau 300 Zeichen', put('github-token', '', this.secretText('G300', 300)), true);
    await letters('Wert 301 Zeichen', put('github-token', '', this.secretText('G301', 301)), false);
    await letters('Wert mit Leerraum außen, getrimmt', put('github-token', '', `  \n${this.secretText('Gt', 30)}\t `), true);
    await letters('Wert mit Zeilenumbruch am Ende', put('github-token', '', `${this.secretText('Gz', 30)}\n`), true);
    await letters('Wert mit Zeilenumbruch innen', put('github-token', '', `${this.secretText('Gi', 30)}\n${'y'.repeat(10)}`), false);
    await letters('Wert mit Sonderzeichen . _ : -', put('github-token', '', this.secretText('Son.der_zei:chen-', 40)), true);
    await letters('Wert mit Umlaut', put('github-token', '', `${this.secretText('Ue', 30)}Ä`), false);
    await letters('Wert mit Schrägstrich', put('github-token', '', `${this.secretText('Sl', 30)}/`), false);
    await letters('Wert fehlt', { projekt: '', art: 'github-token' }, false);
    await letters('Wert null', { projekt: '', art: 'github-token', wert: null }, false);
    await letters('Wert Zahl', { projekt: '', art: 'github-token', wert: 12345678901234567890123 }, false);
    await letters('Wert Liste', { projekt: '', art: 'github-token', wert: [this.secretText('Gl', 40)] }, false);
    await letters('Art fehlt', { projekt: '', wert: this.secretText('Gx', 40) }, false);
    await letters('Art unbekannt', put('gibts-nicht', '', this.secretText('Gu', 40)), false);
    await letters('Art Zahl', { projekt: '', art: 5, wert: this.secretText('Gy', 40) }, false);
    await letters('Platz unbekannt', put('github-token', 'fremd', this.secretText('Gr', 40)), false);
    await letters('Platz Zahl', put('github-token', 5, this.secretText('Gq', 40)), false);
    await letters('Admin-Schlüssel am Projekt', put('admin-key', 'beispiel', this.secretText('Mp', 40)), false);
    await letters('Projekt in Großschreibung', put('github-token', 'Beispiel', this.secretText('Gb', 40)), false);
  }

  restore(gesamt) {
    this.patch('srv/seite/projekte.json', (data) => {
      data.projekte.beispiel.budget = 25.0;
      data.projekte.oelmuehle.budget = 12.35;
      data.chat_budget = 10.0;
      data.gesamt_budget = gesamt;
    });
  }

  async budgets(good) {
    const letters = async (label, body, expected = false) => {
      const result = await this.write(label, '/api/budget', good, JSON.stringify(body));
      this.accepted('/api/budget', label, result, expected);
      return result;
    };
    await letters('gesamt 10000 (Grenze)', { konto: 'gesamt', budget: 10000 }, true);
    await letters('gesamt 10000 mit Reset-Tag 1 und 00:00', { konto: 'gesamt', budget: 10000, tag: 1, uhrzeit: '00:00' }, true);
    await letters('gesamt mit Reset-Tag 28 und 23:59', { konto: 'gesamt', budget: 10000, tag: 28, uhrzeit: '23:59' }, true);
    await letters('gesamt, Tag 0', { konto: 'gesamt', budget: 100, tag: 0, uhrzeit: '08:30' });
    await letters('gesamt, Tag 29', { konto: 'gesamt', budget: 100, tag: 29, uhrzeit: '08:30' });
    await letters('gesamt, Tag negativ', { konto: 'gesamt', budget: 100, tag: -1, uhrzeit: '08:30' });
    await letters('gesamt, Tag Text', { konto: 'gesamt', budget: 100, tag: '5', uhrzeit: '08:30' });
    await letters('gesamt, Tag wahr', { konto: 'gesamt', budget: 100, tag: true, uhrzeit: '08:30' });
    await letters('gesamt, Tag Kommazahl', { konto: 'gesamt', budget: 100, tag: 5.5, uhrzeit: '08:30' });
    await letters('gesamt, Tag null ohne Reset', { konto: 'gesamt', budget: 10000, tag: null, uhrzeit: '08:30' }, true);
    await letters('gesamt, Tag ohne Uhrzeit', { konto: 'gesamt', budget: 100, tag: 5 });
    await letters('gesamt, Uhrzeit 24:00', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '24:00' });
    await letters('gesamt, Uhrzeit 8:30', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '8:30' });
    await letters('gesamt, Uhrzeit 08:60', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '08:60' });
    await letters('gesamt, Uhrzeit mit Zeilenumbruch am Ende (wie Pythons $)', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '08:30\n' }, true);
    await letters('gesamt, Uhrzeit mit Zeilenumbruch am Anfang', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '\n08:30' });
    await letters('gesamt, Uhrzeit mit zwei Zeilenumbrüchen am Ende', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '08:30\n\n' });
    await letters('gesamt, Uhrzeit mit Leerzeichen am Ende', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: '08:30 ' });
    await letters('gesamt, Uhrzeit Zahl', { konto: 'gesamt', budget: 100, tag: 5, uhrzeit: 830 });
    await letters('gesamt, Tag 2 und 23:59', { konto: 'gesamt', budget: 10000, tag: 2, uhrzeit: '23:59' }, true);
    await letters('gesamt 10000.01', { konto: 'gesamt', budget: 10000.01 });
    await letters('gesamt 10000.004 rundet auf 10000', { konto: 'gesamt', budget: 10000.004 }, true);
    await letters('gesamt 0.99', { konto: 'gesamt', budget: 0.99 });
    await letters('gesamt als Text', { konto: 'gesamt', budget: '5000' }, true);
    await letters('gesamt als Text mit Leerraum', { konto: 'gesamt', budget: ' 5000 ' }, true);
    await letters('gesamt als Text mit Komma', { konto: 'gesamt', budget: '5000,5' });
    await letters('gesamt null', { konto: 'gesamt', budget: null });
    await letters('gesamt fehlt', { konto: 'gesamt' });
    await letters('gesamt Liste', { konto: 'gesamt', budget: [5] });
    await letters('gesamt wahr, 1 $ für zwei Projekte', { konto: 'gesamt', budget: true });
    await letters('gesamt NaN als Text', { konto: 'gesamt', budget: 'nan' });
    await letters('gesamt unendlich als Text', { konto: 'gesamt', budget: 'inf' });
    await letters('gesamt Exponent als Text', { konto: 'gesamt', budget: '1e3' }, true);
    await letters('gesamt 10000', { konto: 'gesamt', budget: 10000 }, true);
    this.restore(10000);
    await letters('chat 10000 (Grenze)', { konto: 'chat', budget: 10000 }, true);
    await letters('chat 10001', { konto: 'chat', budget: 10001 });
    await letters('chat 1 (Grenze)', { konto: 'chat', budget: 1 }, true);
    await letters('chat 0.99', { konto: 'chat', budget: 0.99 });
    await letters('chat 2.5 (Rundung im Tagebuch)', { konto: 'chat', budget: 2.5 }, true);
    await letters('chat 3.5 (Rundung im Tagebuch)', { konto: 'chat', budget: 3.5 }, true);
    await letters('chat 1.005 (Rundung auf zwei Stellen)', { konto: 'chat', budget: 1.005 }, true);
    await letters('chat 12.345', { konto: 'chat', budget: 12.345 }, true);
    await letters('chat mit Teilung, wird ignoriert', { konto: 'chat', budget: 20, teilung: 'woche' }, true);
    await letters('chat mit falscher Teilung', { konto: 'chat', budget: 20, teilung: 'jahr' });
    await letters('chat Text', { konto: 'chat', budget: '40' }, true);
    await letters('chat ohne Betrag', { konto: 'chat' });
    await letters('chat Betrag null', { konto: 'chat', budget: null });
    await letters('projekt 10000, passt nicht neben dem anderen', { konto: 'beispiel', budget: 10000 });
    await letters('projekt 9987.65 füllt das Gesamtbudget', { konto: 'beispiel', budget: 9987.65 }, true);
    await letters('projekt 9987.66 ein Cent zu viel', { konto: 'beispiel', budget: 9987.66 });
    await letters('projekt Ölmühle 12.35 wie vorher', { konto: 'oelmuehle', budget: 12.35 }, true);
    await letters('projekt 25 mit Teilung tag', { konto: 'beispiel', budget: 25, teilung: 'tag' }, true);
    await letters('projekt 26 mit Teilung woche', { konto: 'beispiel', budget: 26, teilung: 'woche' }, true);
    await letters('projekt 27 mit Teilung monat', { konto: 'beispiel', budget: 27, teilung: 'monat' }, true);
    await letters('projekt 28 ohne Teilung behält die alte', { konto: 'beispiel', budget: 28 }, true);
    await letters('projekt 29 mit leerer Teilung', { konto: 'beispiel', budget: 29, teilung: '' }, true);
    await letters('projekt 30 mit Teilung null', { konto: 'beispiel', budget: 30, teilung: null }, true);
    await letters('projekt 31 mit Teilung Zahl', { konto: 'beispiel', budget: 31, teilung: 5 });
    await letters('projekt 32 mit Teilung in Großschreibung', { konto: 'beispiel', budget: 32, teilung: 'Tag' });
    await letters('projekt 1 (Grenze)', { konto: 'beispiel', budget: 1 }, true);
    await letters('projekt 0.5', { konto: 'beispiel', budget: 0.5 });
    await letters('projekt 1.5 (Rundung im Tagebuch)', { konto: 'oelmuehle', budget: 1.5 }, true);
    await letters('projekt 10001', { konto: 'oelmuehle', budget: 10001 });
    await letters('projekt unbekannt', { konto: 'fremd', budget: 5 });
    await letters('projekt unbekannt und Betrag falsch', { konto: 'fremd', budget: 0 });
    await letters('Konto fehlt', { budget: 5 });
    await letters('Konto null', { konto: null, budget: 5 });
    await letters('Konto Zahl', { konto: 5, budget: 5 });
    await letters('Konto in Großschreibung', { konto: 'Chat', budget: 5 });
    await letters('Konto Gesamt in Großschreibung', { konto: 'Gesamt', budget: 5 });
    await letters('gesamt klein, kürzt alle Projekte', { konto: 'gesamt', budget: 20 }, true);
    await letters('gesamt klein mit Reset-Tag 7 und 06:15', { konto: 'gesamt', budget: 10, tag: 7, uhrzeit: '06:15' }, true);
    await letters('gesamt gleich, nichts zu kürzen', { konto: 'gesamt', budget: 10 }, true);
    await letters('gesamt 2 gleich der Zahl der Projekte', { konto: 'gesamt', budget: 2 }, true);
    await letters('gesamt 1 weniger als Projekte', { konto: 'gesamt', budget: 1 });
    await letters('gesamt 1.99', { konto: 'gesamt', budget: 1.99 });
    await letters('gesamt wieder groß', { konto: 'gesamt', budget: 10000 }, true);
    await letters('gesamt 200', { konto: 'gesamt', budget: 200 }, true);
    await letters('gesamt 33.33 kürzt mit Abrundung', { konto: 'gesamt', budget: 33.33 }, true);
    await letters('gesamt 7.77 kürzt auf mindestens 1', { konto: 'gesamt', budget: 7.77 }, true);
    await letters('gesamt wieder 200', { konto: 'gesamt', budget: 200 }, true);
    await letters('projekt 10 nach dem Kürzen', { konto: 'beispiel', budget: 10 }, true);
    await letters('projekt Ölmühle 12.35', { konto: 'oelmuehle', budget: 12.35 }, true);
  }

  async changes(good) {
    const letters = async (label, body, expected = false) => {
      const result = await this.write(label, '/api/projekt/aendern', good, JSON.stringify(body));
      this.accepted('/api/projekt/aendern', label, result, expected);
      return result;
    };
    this.restore(200);
    const change = (extra = {}) => ({ projekt: 'beispiel', titel: 'Beispiel neu', budget: 30, ...extra });
    const lang = (anzahl, zeichen = 'ab ') => zeichen.repeat(Math.ceil(anzahl / zeichen.length)).slice(0, anzahl).replace(/ $/, 'c');
    await letters('ohne Schlüssel', change(), true);
    await letters('Titel mit Leerraum und Umlauten', change({ titel: '  Bäckerei Ölmühle  ' }), true);
    await letters('Titel genau 2 Zeichen', change({ titel: 'ab' }), true);
    await letters('Titel genau 40 Zeichen', change({ titel: lang(40) }), true);
    await letters('Titel 41 Zeichen', change({ titel: lang(41) }));
    await letters('Titel 1 Zeichen', change({ titel: 'a' }));
    await letters('Titel 1 Zeichen mit Leerraum', change({ titel: '  a  ' }));
    await letters('Titel 40 Umlaute', change({ titel: lang(40, 'äö ') }), true);
    await letters('Titel 41 Umlaute', change({ titel: lang(41, 'äö ') }));
    await letters('Titel 40 Zeichen außerhalb der Grundebene', change({ titel: '🚢 '.repeat(20).replace(/ $/, '⚓') }), true);
    await letters('Titel 41 Zeichen außerhalb der Grundebene', change({ titel: `${'🚢 '.repeat(20)}⚓` }));
    await letters('Titel mit Anführungszeichen und Schrägstrich', change({ titel: 'Der "Kahn" \\ a/b' }), true);
    await letters('Titel fehlt', { projekt: 'beispiel', budget: 30 });
    await letters('Titel null', change({ titel: null }));
    await letters('Titel Zahl', change({ titel: 12345 }), true);
    await letters('Titel Liste', change({ titel: ['abc'] }), true);
    await letters('Budget 1 (Grenze)', change({ budget: 1 }), true);
    await letters('Budget 10000, passt nicht', change({ budget: 10000 }));
    await letters('Budget 187.65, füllt das Gesamtbudget', change({ budget: 187.65 }), true);
    await letters('Budget 187.66, ein Cent zu viel', change({ budget: 187.66 }));
    await letters('Budget 0.99', change({ budget: 0.99 }));
    await letters('Budget 12.345 gerundet', change({ budget: 12.345 }), true);
    await letters('Budget 2.5 (Rundung im Tagebuch)', change({ budget: 2.5 }), true);
    await letters('Budget 3.5 (Rundung im Tagebuch)', change({ budget: 3.5 }), true);
    await letters('Budget als Text', change({ budget: '15' }), true);
    await letters('Budget fehlt', { projekt: 'beispiel', titel: 'Beispiel' });
    await letters('Budget null', change({ budget: null }));
    await letters('Budget Liste', change({ budget: [5] }));
    await letters('Budget wahr', change({ budget: true }), true);
    await letters('Projekt Ölmühle', { projekt: 'oelmuehle', titel: 'Ölmühle Süd', budget: 12.35 }, true);
    await letters('Projekt unbekannt', { projekt: 'fremd', titel: 'Ab', budget: 5 });
    await letters('Projekt fehlt', { titel: 'Ab', budget: 5 });
    await letters('Projekt Zahl', { projekt: 5, titel: 'Ab', budget: 5 });
    await letters('Projekt unbekannt, Titel zu kurz', { projekt: 'fremd', titel: 'a', budget: 5 });
    await letters('Titel zu kurz, Budget falsch', change({ titel: 'a', budget: 0 }));
    const token = (art, label, length = 40) => ({ [art]: this.secretText(label, length) });
    const withKeys = async (label, schluessel, expected = true, extra = {}) => {
      const result = await letters(label, change({ schluessel, ...extra }), expected);
      const text = result.files?.rust?.['srv/auftrag/schluessel/<brief>.json'];
      const found = text === undefined ? 0 : Number(/^([0-9]+) Briefe:/.exec(text)?.[1] ?? 1);
      const sent = expected && schluessel && typeof schluessel === 'object' && !Array.isArray(schluessel) ? Object.entries(schluessel).filter(([art, wert]) => ['github-token', 'crates-token', 'anthropic-key'].includes(art) && typeof wert === 'string' && wert.trim()).length : 0;
      this.check(`Schreibweg /api/projekt/aendern (${label}): Schlüsselbriefe = ${sent}`, found === sent, `${found}`);
    };
    await withKeys('mit GitHub-Token', token('github-token', 'Ag'));
    await withKeys('mit crates-Token', token('crates-token', 'Ac'));
    await withKeys('mit KI-Schlüssel', token('anthropic-key', 'Ak'));
    await withKeys('mit allen drei Schlüsseln', { ...token('github-token', 'Bg'), ...token('crates-token', 'Bc'), ...token('anthropic-key', 'Bk') });
    await withKeys('mit leeren Schlüsseln', { 'github-token': '', 'crates-token': '   ', 'anthropic-key': null });
    await withKeys('ein Schlüssel neben leeren', { 'github-token': '', ...token('crates-token', 'Cc') });
    await withKeys('Schlüssel mit Leerraum außen', { 'github-token': `  ${this.secretText('Dg', 30)}\n` });
    await withKeys('Schlüssel genau 20 Zeichen', token('github-token', 'E20', 20));
    await withKeys('Schlüssel 19 Zeichen', token('github-token', 'E19', 19), false);
    await withKeys('Schlüssel genau 300 Zeichen', token('github-token', 'E300', 300));
    await withKeys('Schlüssel 301 Zeichen', token('github-token', 'E301', 301), false);
    await withKeys('gültiger und ungültiger Schlüssel zusammen', { ...token('github-token', 'Fg'), 'crates-token': 'kurz' }, false);
    await withKeys('ungültiger KI-Schlüssel', { 'anthropic-key': 'kurz' }, false);
    await withKeys('Schlüssel mit Leerzeichen innen', { 'github-token': `${'a'.repeat(15)} ${'b'.repeat(15)}` }, false);
    await withKeys('unbekannte Schlüsselart, ignoriert', { 'admin-key': this.secretText('Gm', 40), ...token('github-token', 'Gg2') });
    await withKeys('nur unbekannte Schlüsselart', { 'admin-key': this.secretText('Hm', 40) });
    await withKeys('Schlüsselbund leer', {});
    await withKeys('Schlüsselbund null', null);
    await withKeys('Schlüsselbund Liste', [this.secretText('Il', 40)]);
    await withKeys('Schlüsselbund Text', this.secretText('It', 40));
    await withKeys('Schlüssel Zahl', { 'github-token': 12345678901234567890123 }, false);
    await withKeys('Schlüssel Liste', { 'github-token': [this.secretText('Jl', 40)] }, false);
    await withKeys('Schlüssel null', { 'github-token': null });
    await withKeys('Schlüssel gültig, aber Titel zu kurz', token('github-token', 'Kg'), false, { titel: 'a' });
    await withKeys('Schlüssel ungültig bei unbekanntem Projekt', { 'crates-token': 'kurz' }, false, { projekt: 'fremd' });
    await withKeys('gültiger Schlüssel, Budget zu groß', token('github-token', 'Lg'), false, { budget: 10000 });
    await withKeys('gültiger Schlüssel, Titel zu lang', token('github-token', 'Mq'), false, { titel: lang(41) });
    await withKeys('Schlüssel am Ölmühle-Projekt', token('crates-token', 'Nc'), true, { projekt: 'oelmuehle', titel: 'Ölmühle Süd', budget: 12.35 });
  }

  async projects(good) {
    const post = async (label, path, body, expected, parts = []) => {
      const result = await this.write(label, path, good, JSON.stringify(body));
      this.accepted(path, label, result, expected);
      const files = Object.keys(result.files?.rust ?? {});
      for (const part of parts) this.check(`Schreibweg ${path} (${label}): Datei ${part}`, files.includes(part), files.join(', '));
      return result;
    };
    const create = (label, body, expected, parts) => post(label, '/api/projekt', body, expected, parts);
    const remove = (label, body, expected, parts) => post(label, '/api/projekt/entfernen', body, expected, parts);
    const mailboxes = ['wunsch', 'entscheidung', 'schluessel', 'vorschau'].map((folder) => `srv/auftrag/${folder}/<brief>.json`);
    const list = 'srv/seite/projekte.json';
    const diary = 'srv/seite/tagebuch.jsonl';
    const order = (kennung, wert) => this.patch('srv/pruef/strecke/zustand.json', (data) => {
      data[kennung] ??= {};
      if (wert === undefined) delete data[kennung].auftrag;
      else data[kennung].auftrag = wert;
    });
    const release = (kennung, eintrag) => this.patch('srv/auftrag/stand.json', (data) => {
      if (eintrag === undefined) delete data[kennung];
      else data[kennung] = eintrag;
    });
    const month = new Date().toLocaleDateString('sv', { timeZone: 'Europe/Berlin' }).slice(0, 7);
    const account = (kennung) => {
      for (const file of ['srv/seite/ki-kasse.json', 'srv/pruef/strecke/ki-kasse.json']) {
        this.patch(file, (data) => { data.monat = month; data.konten[kennung] = { kosten: 1.5, tage: { '2026-12-10': 1.5 }, reparaturen: { '2026-12-10': 2 } }; });
      }
    };
    this.restore(200);
    this.patch('srv/seite/projekte.json', (data) => { data.abrechnung = { tag: 1, uhrzeit: '00:00' }; });
    const falsy = [{}, [], 0, '', false, null, undefined];
    const key = (label) => ({ 'github-token': this.secretText(label, 40) });
    await create('gründen ohne GitHub-Token im Tresor', { neu: true, titel: 'Neue Mühle', weg: 'rust', idee: 'Eine Mühle, die Öl presst.', budget: 15 }, false);
    this.patch('srv/auftrag/tresor.json', (data) => { data['_:github-token'] = { zeit: 1796730000.0, ok: true, pruefung: 'gültig', konto: 'besitzer' }; });
    await create('anlegen mit vorhandenem Repo, GitHub-Token und Gespräch', { titel: '  Werkbank  ', github: 'besitzer/werkbank', budget: 20, schluessel: key('Pw') }, true, [list, diary, mailboxes[0], mailboxes[2]]);
    await create('anlegen ohne Schlüssel, nur Moment und Prüfen', { titel: 'Zweite Bank', github: 'besitzer/zweite-bank', budget: 1 }, true, [list, diary, mailboxes[0]]);
    await remove('entfernen: Name mit Leerraum außen', { projekt: 'zweite-bank', bestaetigung: ' Zweite Bank ' }, false);
    await remove('entfernen: Zweite Bank, ohne Auftrag und Freigabe', { projekt: 'zweite-bank', bestaetigung: 'Zweite Bank' }, true, [list, diary, ...mailboxes]);
    await create('doppelt: dasselbe Repo', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 5 }, false);
    await create('doppelt: anderer Besitzer, gleicher Name', { titel: 'Werkbank', github: 'andere/werkbank', budget: 5 }, false);
    await create('doppelt: Großschreibung im Repo', { titel: 'Werkbank', github: 'besitzer/Werkbank', budget: 5 }, false);
    await create('doppelt: Beispiel-Repo', { titel: 'Beispiel', github: 'besitzer/beispiel', budget: 5 }, false);
    await create('doppelt: andere Schreibweise mit Punkt', { titel: 'Werkbank', github: 'besitzer/Werkbank.', budget: 5 }, false);
    await create('doppelt, dazu Name zu kurz: Name zuerst', { titel: 'w', github: 'besitzer/werkbank', budget: 5 }, false);
    await create('doppelt, dazu Budget falsch: Budget zuerst', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 0 }, false);
    await create('doppelt mit Schlüssel, der Schlüssel wird nicht eingelegt', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 5, schluessel: key('Pd') }, false);
    await create('anlegen mit falschem Schlüssel vor allem anderen', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 5, schluessel: { 'github-token': 'kurz' } }, false);
    await create('anlegen, neu falsch (0) fällt auf den Weg mit Repo', { neu: 0, titel: 'Kein Neu', github: 'besitzer/kein-neu', budget: 1 }, true, [list, mailboxes[0]]);
    await create('anlegen, neu leer, ohne Repo', { neu: '', titel: 'Kein Neu', budget: 1 }, false);
    await create('anlegen, neu null', { neu: null, titel: 'Kein Neu', budget: 1 }, false);
    await create('anlegen, Titel ist ein Repo-Name mit Umlaut', { titel: 'Ölmühle Nord', github: 'besitzer/oelmuehle-nord', budget: 1 }, true, [list, mailboxes[0]]);
    await create('anlegen, Repo mit Unterstrich wird zu Bindestrich', { titel: 'Unter Strich', github: 'besitzer/unter_strich', budget: 1 }, true, [list, mailboxes[0]]);
    await create('anlegen, Repo nur Satzzeichen im Namen', { titel: 'Punkt', github: 'besitzer/...', budget: 1 }, false);
    await create('anlegen, Budget als Text', { titel: 'Textbudget', github: 'besitzer/textbudget', budget: '2.5' }, true, [list, mailboxes[0]]);
    const early = [['kein-neu', 'Kein Neu'], ['oelmuehle-nord', 'Ölmühle Nord'], ['unter-strich', 'Unter Strich'], ['textbudget', 'Textbudget']];
    for (const [index, [kennung, titel]] of early.entries()) {
      order(kennung, falsy[index]);
      await remove(`entfernen: Auftrag ${JSON.stringify(falsy[index])} zählt nicht als laufend`, { projekt: kennung, bestaetigung: titel }, true, [list, diary, ...mailboxes]);
    }
    const founded = { neu: true, weg: 'rust', idee: 'Eine kleine Anwendung für den Vergleich.', budget: 15 };
    await create('gründen mit Weg Rust und Idee', { ...founded, titel: 'Neue Mühle' }, true, [list, diary, mailboxes[1]]);
    await create('gründen: dieselbe Mühle noch einmal', { ...founded, titel: 'Neue Mühle' }, false);
    await create('gründen: Name nur anders geschrieben, gleicher Kurzname', { ...founded, titel: 'neue mühle' }, false);
    await create('gründen: Name mit Leerraum außen, gleicher Kurzname', { ...founded, titel: '  Neue Mühle  ' }, false);
    await create('gründen: Name aus Kurzname von Werkbank', { ...founded, titel: 'Werkbank' }, false);
    await create('gründen: Weg fehlt', { ...founded, titel: 'Ohne Weg', weg: undefined }, false);
    await create('gründen: Weg unbekannt', { ...founded, titel: 'Falscher Weg', weg: 'cobol' }, false);
    await create('gründen: Weg in Großschreibung', { ...founded, titel: 'Großer Weg', weg: 'Rust' }, false);
    await create('gründen: Weg Zahl', { ...founded, titel: 'Zahlenweg', weg: 5 }, false);
    await create('gründen: Idee fehlt', { ...founded, titel: 'Ohne Idee', idee: undefined }, false);
    await create('gründen: Idee 9 Zeichen', { ...founded, titel: 'Kurze Idee', idee: 'x'.repeat(9) }, false);
    await create('gründen: Idee 9 Zeichen und Leerraum außen', { ...founded, titel: 'Kurze Idee', idee: `  ${'x'.repeat(9)}  ` }, false);
    await create('gründen: Name zu kurz', { ...founded, titel: 'a' }, false);
    await create('gründen: Name zu lang', { ...founded, titel: 'n'.repeat(41) }, false);
    await create('gründen: Name mit Sonderzeichen', { ...founded, titel: 'Ab/Cd' }, false);
    await create('gründen: Name nur Umlaute ohne Kurzname', { ...founded, titel: '...' }, false);
    await create('gründen: Budget fehlt', { ...founded, titel: 'Ohne Geld', budget: undefined }, false);
    await create('gründen: Budget 0', { ...founded, titel: 'Ohne Geld', budget: 0 }, false);
    await create('gründen: Budget Text', { ...founded, titel: 'Textgeld', budget: 'viel' }, false);
    await create('gründen: Token im Schlüsselbund bleibt unbeachtet', { ...founded, titel: 'Bund Eins', budget: 1, schluessel: key('Pg') }, true, [list, diary, mailboxes[1]]);
    await create('gründen: Idee genau 10 Zeichen', { ...founded, titel: 'Idee Zehn', idee: 'x'.repeat(10), budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: Idee 2001 Zeichen wird gekürzt', { ...founded, titel: 'Idee Lang', idee: 'y'.repeat(2001), budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: Weg Rust + WebAssembly', { ...founded, titel: 'Weg Wasm', weg: 'rust-wasm', budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: Weg Python', { ...founded, titel: 'Weg Python', weg: 'python', budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: Weg Vanilla JS', { ...founded, titel: 'Weg JS', weg: 'javascript', budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: neu als Text', { ...founded, neu: 'ja', titel: 'Neu Text', budget: 1 }, true, [list, mailboxes[1]]);
    await create('gründen: neu als Zahl 1', { ...founded, neu: 1, titel: 'Neu Eins', budget: 1 }, true, [list, mailboxes[1]]);
    const state = JSON.parse(readFileSync(join(this.wurzel.rust, 'srv', 'seite', 'projekte.json'), 'utf8'));
    this.check('Projekte: genau zwölf vor der Grenze', Object.keys(state.projekte).length === 12, Object.keys(state.projekte).join(', '));
    await create('Grenze: 13. Projekt mit Repo', { titel: 'Dreizehn', github: 'besitzer/dreizehn', budget: 1 }, false);
    await create('Grenze: 13. Projekt gründen', { ...founded, titel: 'Dreizehn', budget: 1 }, false);
    await create('Grenze: 13. Projekt, doppelt (Grenze zuerst)', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 1 }, false);
    const names = ['Bund Eins', 'Idee Zehn', 'Idee Lang'];
    const slugs = ['bund-eins', 'idee-zehn', 'idee-lang'];
    for (const [index, kennung] of slugs.entries()) {
      order(kennung, falsy[index + 4]);
      await remove(`entfernen: Auftrag ${JSON.stringify(falsy[index + 4]) ?? 'fehlt'} zählt nicht als laufend`, { projekt: kennung, bestaetigung: names[index] }, true, [list, diary, ...mailboxes]);
    }
    await create('Grenze: wieder Platz, 12. Projekt ist doppelt', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 1 }, false);
    const rest = ['weg-wasm', 'weg-python', 'weg-js', 'neu-text', 'neu-eins'];
    const restNames = ['Weg Wasm', 'Weg Python', 'Weg JS', 'Neu Text', 'Neu Eins'];
    for (const [index, kennung] of rest.entries()) await remove(`entfernen: ${restNames[index]}`, { projekt: kennung, bestaetigung: restNames[index] }, true, [list, diary, ...mailboxes]);
    await create('Budget: ein Cent mehr als frei', { titel: 'Zu Teuer', github: 'besitzer/zu-teuer', budget: 127.66 }, false);
    await create('Budget: 10000 $', { titel: 'Zu Teuer', github: 'besitzer/zu-teuer', budget: 10000 }, false);
    await create('Budget: gründen, ein Cent mehr als frei', { ...founded, titel: 'Zu Teuer', budget: 127.66 }, false);
    await create('Budget: Schlüssel ändern nichts, wenn es nicht passt', { titel: 'Zu Teuer', github: 'besitzer/zu-teuer', budget: 127.66, schluessel: key('Pt') }, false);
    await create('Budget: genau das, was frei ist', { titel: 'Voll', github: 'besitzer/voll', budget: 127.65 }, true, [list, diary, mailboxes[0]]);
    await create('Budget: nichts mehr frei', { titel: 'Leer', github: 'besitzer/leer', budget: 1 }, false);
    await create('Budget: nichts mehr frei beim Gründen', { ...founded, titel: 'Leer', budget: 1 }, false);
    await remove('entfernen: Voll gibt das Budget frei', { projekt: 'voll', bestaetigung: 'Voll' }, true, [list, diary, ...mailboxes]);
    await create('Budget: nach dem Entfernen ist es wieder frei', { titel: 'Leer', github: 'besitzer/leer', budget: 127.65 }, true, [list, mailboxes[0]]);
    await remove('entfernen: Leer', { projekt: 'leer', bestaetigung: 'Leer' }, true, [list, ...mailboxes]);
    await remove('entfernen: unbekanntes Projekt', { projekt: 'fremd', bestaetigung: 'Fremd' }, false);
    await remove('entfernen: unbekanntes Projekt, Name falsch', { projekt: 'fremd', bestaetigung: '' }, false);
    await remove('entfernen: Projekt fehlt', { bestaetigung: 'Beispiel' }, false);
    await remove('entfernen: Projekt Zahl', { projekt: 5, bestaetigung: 'Beispiel' }, false);
    await remove('entfernen: Projekt in Großschreibung', { projekt: 'Werkbank', bestaetigung: 'Werkbank' }, false);
    await remove('entfernen: Bestätigung fehlt', { projekt: 'werkbank' }, false);
    await remove('entfernen: Bestätigung null', { projekt: 'werkbank', bestaetigung: null }, false);
    await remove('entfernen: Bestätigung Zahl', { projekt: 'werkbank', bestaetigung: 5 }, false);
    await remove('entfernen: Bestätigung in Kleinbuchstaben', { projekt: 'werkbank', bestaetigung: 'werkbank' }, false);
    await remove('entfernen: Bestätigung mit Leerraum innen', { projekt: 'werkbank', bestaetigung: 'Werk bank' }, false);
    await remove('entfernen: Bestätigung ist die Kennung des anderen Projekts', { projekt: 'werkbank', bestaetigung: 'Beispiel' }, false);
    await remove('entfernen: Beispiel mit richtigem Namen, Auftrag läuft', { projekt: 'beispiel', bestaetigung: 'Beispiel' }, false);
    await remove('entfernen: Beispiel mit falschem Namen, Name zuerst', { projekt: 'beispiel', bestaetigung: 'falsch' }, false);
    for (const [label, wert] of [['Text', 'x'], ['Zahl 1', 1], ['Wahrheit', true], ['Liste mit Inhalt', [1]], ['Objekt mit Inhalt', { id: 'a1' }]]) {
      order('werkbank', wert);
      await remove(`entfernen: Auftrag ${label} hält das Projekt fest`, { projekt: 'werkbank', bestaetigung: 'Werkbank' }, false);
    }
    order('werkbank', undefined);
    const offen = [['wartet', {}], ['nacharbeit', {}], ['frage', {}], ['läuft', {}], ['gescheitert, zusammengeführt', { zusammen: true }]];
    for (const [status, extra] of offen) {
      release('werkbank', { status: status.split(',')[0], sha: 'abc1234', zeit: 1796810000.0, ...extra });
      await remove(`entfernen: Freigabe ${status} ist offen`, { projekt: 'werkbank', bestaetigung: 'Werkbank' }, false);
    }
    order('werkbank', { id: 'a2', status: 'läuft' });
    await remove('entfernen: Auftrag und offene Freigabe, der Auftrag zuerst', { projekt: 'werkbank', bestaetigung: 'Werkbank' }, false);
    order('werkbank', undefined);
    release('werkbank', { status: 'gescheitert', sha: 'abc1234', zeit: 1796810000.0, zusammen: false });
    account('werkbank');
    await remove('entfernen: gescheiterte Freigabe ohne Zusammenführung, mit Konto in beiden Kassen', { projekt: 'werkbank', bestaetigung: 'Werkbank' }, true, [list, diary, 'srv/pruef/strecke/ki-kasse.json', ...mailboxes]);
    await create('anlegen: das entfernte Repo ist wieder frei', { titel: 'Werkbank', github: 'besitzer/werkbank', budget: 20 }, true, [list, diary, mailboxes[0]]);
    await remove('entfernen: Werkbank, zweites Mal', { projekt: 'werkbank', bestaetigung: 'Werkbank' }, true, [list, diary, ...mailboxes]);
    await remove('entfernen: Neue Mühle', { projekt: 'neue-muehle', bestaetigung: 'Neue Mühle' }, true, [list, diary, ...mailboxes]);
    await remove('entfernen: Neue Mühle ist weg', { projekt: 'neue-muehle', bestaetigung: 'Neue Mühle' }, false);
    release('werkbank', undefined);
  }

  async hidden() {
    const sides = [['python', this.children[0]], ['rust', this.children[1]]];
    this.check('Schlüsselwerte: es wurden Werte verschickt', this.secrets.length >= 40, `${this.secrets.length}`);
    for (const [side, child] of sides) {
      const leaked = this.secrets.filter((value) => child.log.includes(value));
      this.check(`Schlüsselwerte: keiner im Protokoll (${side})`, leaked.length === 0, leaked.join(', '));
      const files = this.capture(this.wurzel[side]);
      const lines = [...files.entries()].filter(([path]) => /tagebuch[^/]*$/.test(path) || path.endsWith('projekte.json') || path.endsWith('zustand.json') || path.endsWith('ki-kasse.json'));
      this.check(`Schlüsselwerte: Tagebücher (${side}) gefunden`, lines.some(([path]) => path === 'srv/seite/tagebuch.jsonl') && lines.length >= 3, lines.map(([path]) => path).join(', '));
      for (const [path, text] of lines) {
        const inside = this.secrets.filter((value) => text.includes(value));
        this.check(`Schlüsselwerte: keiner in ${path} (${side})`, inside.length === 0, inside.join(', '));
      }
      const briefe = [...files.entries()].filter(([path, text]) => path.startsWith('srv/auftrag/schluessel/') && this.secrets.some((value) => text.includes(value)));
      this.check(`Schlüsselwerte: Gegenprobe, die Schlüsselbriefe (${side}) tragen die Werte und das Suchen findet sie`, briefe.length >= 20, `${briefe.length}`);
      const diary = files.get('srv/seite/tagebuch.jsonl') ?? '';
      this.check(`Schlüsselwerte: Tagebuch ${side} nennt Hineinlegen, Budget und Änderung`, diary.includes('hineingelegt') && diary.includes('Budget') && diary.includes('geändert'));
      const answers = this.bodies[side].filter((text) => this.secrets.some((value) => text.includes(value)));
      this.check(`Schlüsselwerte: keiner in einer Antwort (${side})`, answers.length === 0, answers.slice(0, 2).join(' | '));
    }
  }

  async write(label, path, headers, body) {
    const sides = [['python', Vergleich.pythonPort], ['rust', Vergleich.rustPort]];
    const before = Object.fromEntries(sides.map(([side]) => [side, this.capture(this.wurzel[side])]));
    const answers = {};
    for (const [side, port] of sides) {
      answers[side] = await this.post(port, path, headers, body, '127.0.0.2');
      this.bodies[side].push(answers[side].body?.toString() ?? '');
    }
    const name = `Schreibweg ${path} (${label})`;
    const { python, rust } = answers;
    this.check(`${name}: beide Seiten antworten`, !python.error && !rust.error, `Python ${python.error}, Rust ${rust.error}`);
    if (python.error || rust.error) return { answers };
    const text = Object.fromEntries(sides.map(([side]) => [side, this.unifyText(answers[side].body.toString(), this.known())]));
    this.check(`${name}: Status`, python.status === rust.status, `Python ${python.status}, Rust ${rust.status}`);
    this.check(`${name}: Inhalt`, text.python === text.rust, `\n  Python ${text.python}\n  Rust   ${text.rust}`);
    const heads = Object.fromEntries(sides.map(([side]) => [side, JSON.stringify(this.visible(answers[side].headers)).replace(/"content-length":"[0-9]+",?/, '')]));
    this.check(`${name}: Köpfe`, heads.python === heads.rust, `\n  Python ${heads.python}\n  Rust   ${heads.rust}`);
    const files = Object.fromEntries(sides.map(([side]) => [side, this.changed(before[side], this.capture(this.wurzel[side]), this.wurzel[side])]));
    const names = new Set([...Object.keys(files.python), ...Object.keys(files.rust)]);
    this.check(`${name}: geänderte Dateien`, JSON.stringify(Object.keys(files.python)) === JSON.stringify(Object.keys(files.rust)), `\n  Python ${Object.keys(files.python)}\n  Rust   ${Object.keys(files.rust)}`);
    for (const file of names) this.check(`${name}: Datei ${file}`, files.python[file] === files.rust[file], this.firstDifference(files.python[file], files.rust[file]));
    return { answers, files };
  }

  async writes() {
    const good = { origin: this.origin(), 'content-type': 'application/json' };
    const first = await this.write('merken', '/api/anweisung', good, '{"text": "  Immer Tests schreiben  "}');
    const rustFiles = Object.keys(first.files?.rust ?? {});
    this.check('Schreibweg merken: Anweisungen und Tagebuch geändert', rustFiles.includes('srv/seite/anweisungen.json') && rustFiles.includes('srv/seite/tagebuch.jsonl'), rustFiles.join(', '));
    await this.write('löschen, vorhandene Kennung', '/api/anweisung/loeschen', good, '{"id": "a1b2c3d4e5"}');
    for (const side of ['python', 'rust']) {
      const port = side === 'python' ? Vergleich.pythonPort : Vergleich.rustPort;
      const id = JSON.parse(first.answers[side].body.toString()).id;
      const before = this.capture(this.wurzel[side]);
      const answer = await this.post(port, '/api/anweisung/loeschen', good, JSON.stringify({ id }), '127.0.0.2');
      const after = this.changed(before, this.capture(this.wurzel[side]), this.wurzel[side]);
      this.check(`Schreibweg anweisung.loeschen (eben gemerkte Kennung, ${side})`, answer.status === 200 && after['srv/seite/anweisungen.json'] !== undefined && !after['srv/seite/anweisungen.json'].includes(id), `${answer.status}`);
    }
    await this.write('neues Gespräch', '/api/chat/neu', good, '{}');
    await this.jobs(good);
    await this.rules(good);
    await this.actions(good);
    await this.keys(good);
    await this.budgets(good);
    await this.changes(good);
    await this.projects(good);
    await this.refusals();
    await this.hidden();
    await this.methods();
    await this.framing();
  }

  raw(port, bytes, from, close) {
    return new Promise((done) => {
      const chunks = [];
      let finished = false;
      const finish = (extra) => { if (!finished) { finished = true; done({ data: Buffer.concat(chunks), ...extra }); } };
      const socket = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false, localAddress: from });
      socket.setTimeout(10000, () => { socket.destroy(); finish({ timeout: true }); });
      socket.on('secureConnect', () => (close ? socket.end(bytes) : socket.write(bytes)));
      socket.on('data', (chunk) => chunks.push(chunk));
      socket.on('error', (error) => finish({ error: error.code ?? error.message }));
      socket.on('close', () => finish({}));
    });
  }

  responses(data) {
    const list = [];
    let rest = data;
    while (rest.length) {
      const end = rest.indexOf('\r\n\r\n');
      if (end < 0) { list.push({ broken: rest.toString('latin1') }); break; }
      const lines = rest.subarray(0, end).toString('latin1').split('\r\n');
      const headers = {};
      for (const line of lines.slice(1)) {
        const colon = line.indexOf(':');
        headers[line.slice(0, colon).toLowerCase()] = line.slice(colon + 1).trim();
      }
      const status = Number(lines[0].split(' ')[1]);
      const length = headers['content-length'] === undefined ? rest.length - end - 4 : Number(headers['content-length']);
      list.push({ status, headers: this.visible(headers), body: rest.subarray(end + 4, end + 4 + length).toString('latin1') });
      rest = rest.subarray(end + 4 + length);
    }
    return list;
  }

  request(method, path, headers, body = Buffer.alloc(0), length = body.length) {
    const lines = [`${method} ${path} HTTP/1.1`, 'Host: vergleich', 'Connection: close'];
    for (const [name, value] of Object.entries(headers)) lines.push(`${name}: ${value}`);
    if (length !== null) lines.push(`Content-Length: ${length}`);
    return Buffer.concat([Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1'), Buffer.from(body)]);
  }

  async protocolCase(label, bytes, from = '127.0.0.2', close = false, known = null) {
    const sides = [['python', Vergleich.pythonPort], ['rust', Vergleich.rustPort]];
    const result = {};
    const before = Object.fromEntries(sides.map(([side]) => [side, this.capture(this.wurzel[side])]));
    for (const [side, port] of sides) {
      let answer = await this.raw(port, bytes, from, close);
      if (answer.error === 'EADDRNOTAVAIL') answer = await this.raw(port, bytes, undefined, close);
      result[side] = answer;
    }
    const name = `Protokoll ${label}`;
    const files = Object.fromEntries(sides.map(([side]) => [side, this.changed(before[side], this.capture(this.wurzel[side]), this.wurzel[side])]));
    for (const file of new Set([...Object.keys(files.python), ...Object.keys(files.rust)])) this.check(`${name}: Datei ${file}`, files.python[file] === files.rust[file], this.firstDifference(files.python[file], files.rust[file]));
    result.files = files;
    const { python, rust } = result;
    this.check(`${name}: beide Seiten antworten ohne Fehler und Zeitüberschreitung`, !python.error && !rust.error && !python.timeout && !rust.timeout, `Python ${python.error ?? python.timeout}, Rust ${rust.error ?? rust.timeout}`);
    if (python.error || rust.error || python.timeout || rust.timeout) return result;
    const left = this.responses(python.data);
    const right = this.responses(rust.data);
    if (known) {
      this.check(`${name}: bewusste Abweichung bleibt wie festgehalten (Python ${known.python}, Rust ${known.rust})`, left.length === 1 && right.length === 1 && left[0].status === known.python && right[0].status === known.rust, `Python ${left.map((answer) => answer.status)}, Rust ${right.map((answer) => answer.status)}`);
      return result;
    }
    this.check(`${name}: Anzahl der Antworten`, left.length === right.length, `Python ${left.length}, Rust ${right.length}`);
    for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
      this.check(`${name}: Status`, left[index].status === right[index].status, `Python ${left[index].status}, Rust ${right[index].status}`);
      this.check(`${name}: Köpfe`, JSON.stringify(left[index].headers) === JSON.stringify(right[index].headers), `\n  Python ${JSON.stringify(left[index].headers)}\n  Rust   ${JSON.stringify(right[index].headers)}`);
      this.check(`${name}: Inhalt`, left[index].body === right[index].body, `\n  Python ${left[index].body}\n  Rust   ${right[index].body}`);
    }
    result.parsed = { python: left, rust: right };
    return result;
  }

  async methods() {
    const origin = this.origin();
    const good = { Origin: origin, 'Content-Type': 'application/json' };
    const paths = ['/', '/index.html', '/app.js', '/styles.css', '/manifest.webmanifest', '/tower-ca.crt', '/fehlt.css', '/kunden/42', '/api', '/api/', '/api/status', '/api/live', '/api/gibtsnicht', '/api/auftrag', '/api/chat/neu', '/api/bericht/beispiel-20261209-101010', '/api/auftrag?x=1'];
    for (const method of ['PUT', 'DELETE', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT', 'FOO']) {
      for (const path of paths) {
        const result = await this.protocolCase(`${method} ${path}`, this.request(method, path, {}, Buffer.alloc(0), method === 'PUT' || method === 'PATCH' ? 0 : null));
        const rust = result.parsed?.rust?.[0];
        if (rust && path === '/api/live') this.check(`Protokoll ${method} ${path}: kein Live-Kanal`, rust.headers['content-type'] !== 'text/event-stream');
      }
    }
    for (const method of ['PUT', 'DELETE', 'OPTIONS', 'PATCH']) {
      for (const path of ['/api/auftrag', '/api/anweisung', '/app.js', '/gibtsnicht']) {
        await this.protocolCase(`${method} ${path} mit JSON, aus dem Heimnetz`, this.request(method, path, good, Buffer.from('{"text": "Immer Tests schreiben"}')));
        await this.protocolCase(`${method} ${path} mit JSON, vom Tower`, this.request(method, path, good, Buffer.from('{}')), '127.0.0.1');
        await this.protocolCase(`${method} ${path} mit fremder Herkunft`, this.request(method, path, { Origin: 'https://fremd.example', 'Content-Type': 'application/json' }, Buffer.from('{}')));
      }
    }
    for (const method of ['PUT', 'DELETE', 'OPTIONS', 'PATCH']) {
      const before = Object.fromEntries([['python', this.wurzel.python], ['rust', this.wurzel.rust]].map(([side, wurzel]) => [side, this.capture(wurzel)]));
      await this.protocolCase(`${method} /api/anweisung ohne Dateiwirkung`, this.request(method, '/api/anweisung', good, Buffer.from('{"text": "Diese Anweisung darf nicht entstehen"}')));
      for (const side of ['python', 'rust']) {
        const changes = this.changed(before[side], this.capture(this.wurzel[side]), this.wurzel[side]);
        this.check(`Protokoll ${method} /api/anweisung: ${side} schreibt nichts`, Object.keys(changes).length === 0, Object.keys(changes).join(', '));
      }
    }
  }

  static deliberate = {
    'Content-Length keine Zahl': { python: 413, rust: 400 },
    'Content-Length negativ': { python: 413, rust: 400 },
    'Content-Length mit Plus': { python: 422, rust: 400 },
    'Content-Length mit Unterstrich': { python: 422, rust: 400 },
    'Content-Length riesig': { python: 413, rust: 400 },
    'Content-Length zu groß, Verbindung bricht ab': { python: 422, rust: 400 },
    'Content-Length 131072, nur ein Teil': { python: 422, rust: 400 },
    'Ersatzzeichen als UTF-8': { python: 422, rust: 400 },
    'einzelnes Ersatzzeichen als Escape': { python: 422, rust: 400 }
  };

  async framing() {
    const origin = this.origin();
    const good = { Origin: origin, 'Content-Type': 'application/json' };
    const path = '/api/moment';
    const pad = (size) => {
      const head = '{"projekt": "fremd", "fuell": "';
      const tail = '"}';
      return Buffer.from(head + 'f'.repeat(size - head.length - tail.length) + tail);
    };
    const exact = pad(131072);
    const over = pad(131073);
    this.check('Rahmen: Füllung hat genau 131072 und 131073 Bytes', exact.length === 131072 && over.length === 131073);
    const body = Buffer.from('{"projekt": "fremd"}');
    const cases = [
      ['Content-Length fehlt', this.request('POST', path, good, body, null)],
      ['Content-Length 0 mit Inhalt', this.request('POST', path, good, body, 0)],
      ['Content-Length 0 ohne Inhalt', this.request('POST', path, good, Buffer.alloc(0), 0)],
      ['Content-Length keine Zahl', this.request('POST', path, good, body, 'abc')],
      ['Content-Length negativ', this.request('POST', path, good, body, -5)],
      ['Content-Length mit Plus', this.request('POST', path, good, body, `+${body.length}`)],
      ['Content-Length mit Leerraum', this.request('POST', path, good, body, ` ${body.length} `)],
      ['Content-Length mit Unterstrich', this.request('POST', path, good, body, '2_0')],
      ['Content-Length mit führender Null', this.request('POST', path, good, body, `0${body.length}`)],
      ['Content-Length riesig', this.request('POST', path, good, body, '99999999999999999999999')],
      ['Content-Length zu klein', this.request('POST', path, good, body, 5)],
      ['Content-Length zu klein, Rest ergibt gültiges JSON', this.request('POST', path, good, Buffer.from('{}xxxxxxxxxxxxxxxx'), 2)],
      ['Content-Length zu groß, Verbindung bricht ab', this.request('POST', path, good, body, body.length + 50), true],
      ['Content-Length 131073 ohne Inhalt', this.request('POST', path, good, Buffer.alloc(0), 131073)],
      ['Content-Length 131072 ohne Inhalt', this.request('POST', path, good, Buffer.alloc(0), 131072), true],
      ['Content-Length 131072, nur ein Teil', this.request('POST', path, good, body, 131072), true],
      ['genau 131072 Bytes', this.request('POST', path, good, exact)],
      ['131073 Bytes', this.request('POST', path, good, over)],
      ['131073 Bytes, Auftrag', this.request('POST', '/api/auftrag', good, over)],
      ['131072 Bytes, Auftrag', this.request('POST', '/api/auftrag', good, exact)],
      ['131073 Bytes, unbekannter Pfad', this.request('POST', '/api/gibtsnicht', good, over)],
      ['131073 Bytes, fremde Herkunft', this.request('POST', path, { Origin: 'https://fremd.example', 'Content-Type': 'application/json' }, over)],
      ['131073 Bytes, ohne Inhaltstyp', this.request('POST', path, { Origin: origin }, over)],
      ['Transfer-Encoding chunked ohne Content-Length', this.request('POST', path, { ...good, 'Transfer-Encoding': 'chunked' }, Buffer.from(`${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`), null)],
      ['Inhalt mit Byte-Order-Mark', this.request('POST', path, good, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), body]))],
      ['Byte-Order-Mark allein', this.request('POST', path, good, Buffer.from([0xef, 0xbb, 0xbf]))],
      ['UTF-16 mit Byte-Order-Mark', this.request('POST', path, good, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('{"projekt": "fremd"}', 'utf16le')]))],
      ['UTF-16 ohne Byte-Order-Mark', this.request('POST', path, good, Buffer.from('{"projekt": "fremd"}', 'utf16le'))],
      ['ungültiges UTF-8 in einem Wert', this.request('POST', path, good, Buffer.concat([Buffer.from('{"projekt": "'), Buffer.from([0xff, 0xfe]), Buffer.from('"}')]))],
      ['ungültiges UTF-8 in einem Schlüssel', this.request('POST', path, good, Buffer.concat([Buffer.from('{"'), Buffer.from([0xc3]), Buffer.from('": 1}')]))],
      ['abgeschnittenes UTF-8 am Ende', this.request('POST', path, good, Buffer.concat([Buffer.from('{"projekt": "fremd"} '), Buffer.from([0xe2, 0x82])]))],
      ['Überlang kodiertes UTF-8', this.request('POST', path, good, Buffer.concat([Buffer.from('{"projekt": "'), Buffer.from([0xc0, 0x80]), Buffer.from('"}')]))],
      ['Ersatzzeichen als UTF-8', this.request('POST', path, good, Buffer.concat([Buffer.from('{"projekt": "'), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from('"}')]))],
      ['gültiges UTF-8 mit Umlauten und Emoji', this.request('POST', path, good, Buffer.from('{"projekt": "fremd Ölmühle 😀"}'))],
      ['einzelnes Ersatzzeichen als Escape', this.request('POST', path, good, Buffer.from('{"projekt": "\\ud800"}'))],
      ['doppelte Schlüssel, letzter gilt', this.request('POST', path, good, Buffer.from('{"projekt": "fremd", "projekt": "beispiel"}'))],
      ['doppelte Schlüssel, erster wäre gültig', this.request('POST', path, good, Buffer.from('{"projekt": "beispiel", "projekt": "fremd"}'))],
      ['doppelter Schlüssel mit Escape', this.request('POST', path, good, Buffer.from('{"projekt": "beispiel", "proje\\u006bt": "fremd"}'))],
      ['NaN als Wert', this.request('POST', path, good, Buffer.from('{"projekt": NaN}'))],
      ['Leerraum um das Objekt', this.request('POST', path, good, Buffer.from(' \n\t{"projekt": "fremd"}\r\n '))],
      ['zwei Objekte hintereinander', this.request('POST', path, good, Buffer.from('{}{}'))],
      ['Komma am Ende', this.request('POST', path, good, Buffer.from('{"projekt": "fremd",}'))],
      ['NUL im Inhalt', this.request('POST', path, good, Buffer.from('{"projekt": "a\u0000b"}'))],
      ['Steuerzeichen in einem Text', this.request('POST', path, good, Buffer.from('{"projekt": "a\nb"}'))]
    ];
    for (const [label, bytes, close, known] of cases) await this.protocolCase(label, bytes, '127.0.0.2', close === true, known ?? Vergleich.deliberate[label] ?? null);
  }

  async refusals() {
    const good = { origin: this.origin(), 'content-type': 'application/json' };
    const reply = (label, path, result) => {
      const rust = result.answers?.rust;
      if (!rust || rust.error) return;
      this.check(`Schreibweg ${path} (${label}): 503 mit Code ki`, rust.status === 503 && JSON.parse(rust.body.toString()).error?.code === 'ki', `${rust.status} ${rust.body}`);
      this.check(`Schreibweg ${path} (${label}): ohne Dateiwirkung`, Object.keys(result.files?.rust ?? {}).length === 0, Object.keys(result.files?.rust ?? {}).join(', '));
    };
    const key = 'srv/pruef/.config/pruef/anthropic-key';
    const month = new Date().toISOString().slice(0, 7);
    this.restore(200);
    for (const file of ['srv/pruef/strecke/ki-kasse.json', 'srv/seite/ki-kasse.json']) this.patch(file, (data) => { data.monat = month; });
    const asks = [
      ['Frage', '/api/chat', JSON.stringify({ text: 'Was läuft gerade?' })],
      ['Frage mit Umlauten', '/api/chat', JSON.stringify({ text: 'Wie viel kostet die Ölmühle?' })],
      ['Frage mit 2000 Zeichen', '/api/chat', JSON.stringify({ text: 'f'.repeat(2000) })],
      ['Regelhilfe', '/api/regeln/helfer', JSON.stringify({ projekt: 'beispiel', text: 'Neue Regel bitte' })],
      ['Regelhilfe mit Verlauf', '/api/regeln/helfer', JSON.stringify({ projekt: 'beispiel', text: 'Neue Regel bitte', verlauf: [{ wer: 'du', text: 'Hallo' }, 'kein Objekt', { wer: 'ki' }] })],
      ['Regelhilfe mit 1000 Zeichen', '/api/regeln/helfer', JSON.stringify({ projekt: 'beispiel', text: 'r'.repeat(1000) })],
      ['Regelhilfe für das zweite Projekt', '/api/regeln/helfer', JSON.stringify({ projekt: 'oelmuehle', text: 'Neue Regel bitte' })]
    ];
    this.patch('srv/seite/projekte.json', (data) => { data.gesamt_budget = 1; });
    for (const [label, path, body] of asks) reply(`Kasse gesperrt, ${label}`, path, await this.write(`Kasse gesperrt, ${label}`, path, good, body));
    this.restore(200);
    for (const side of ['python', 'rust']) rmSync(join(this.wurzel[side], key));
    for (const [label, path, body] of asks) reply(`ohne Schlüssel, ${label}`, path, await this.write(`ohne Schlüssel, ${label}`, path, good, body));
    this.patch('srv/seite/projekte.json', (data) => { data.gesamt_budget = 1; });
    for (const [label, path, body] of [asks[0], asks[3]]) reply(`ohne Schlüssel und gesperrt, ${label}`, path, await this.write(`ohne Schlüssel und gesperrt, ${label}`, path, good, body));
    this.restore(200);
    for (const side of ['python', 'rust']) {
      mkdirSync(dirname(join(this.wurzel[side], key)), { recursive: true });
      writeFileSync(join(this.wurzel[side], key), 'sk-ant-vergleich\n');
    }
  }

  contract() {
    return new Promise((done) => {
      const child = spawn(process.execPath, [join(Vergleich.root, 'tests', 'vertrag.test.mjs'), `https://127.0.0.1:${Vergleich.rustPort}`, 'seite'], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, VERTRAG_SPUR: '1', NODE_TLS_REJECT_UNAUTHORIZED: '0' } });
      let output = '';
      child.stdout.on('data', (chunk) => { output += chunk; });
      child.stderr.on('data', (chunk) => { output += chunk; });
      const timer = setTimeout(() => { output += '\nZeitüberschreitung nach 60 Sekunden'; child.kill('SIGKILL'); }, 60000);
      child.on('close', (status) => { clearTimeout(timer); done({ status: status ?? 1, output }); });
    });
  }

  async run() {
    try {
      const program = this.program();
      const python = this.startPython();
      const rust = this.startRust(program);
      await Promise.all([this.waitFor(Vergleich.pythonPort, python), this.waitFor(Vergleich.rustPort, rust)]);
      await this.transport();
      const paths = this.paths();
      for (const path of paths) for (const method of ['GET', 'HEAD']) await this.compare(path, method);
      await this.status();
      await this.liveChannel();
      await this.rejections();
      await this.writes();
      const vertrag = await this.contract();
      this.check('Vertragstest, Teil Seite, gegen die Rust-Seite', vertrag.status === 0, vertrag.output.split('\n').slice(-12).join('\n'));
      const index = await this.fetch(Vergleich.rustPort, true, 'GET', '/');
      this.check('Rückfall liefert die echte index.html', index.body.equals(readFileSync(join(Vergleich.root, 'strecke', 'seite', 'index.html'))));
      const script = await this.fetch(Vergleich.rustPort, true, 'GET', '/app.js');
      this.check('app.js unverändert ausgeliefert', script.body.equals(readFileSync(join(Vergleich.root, 'strecke', 'seite', 'app.js'))));
    } catch (error) {
      this.fail.push(`Abbruch: ${error.message}`);
    } finally {
      this.stop();
    }
    if (this.fail.length) {
      console.log(`FEHLER ${this.fail.length}/${this.count}:\n- ${this.fail.join('\n- ')}`);
      return 1;
    }
    console.log(`OK: ${this.count}/${this.count} Vergleiche zwischen Python und Rust (Port ${Vergleich.pythonPort} und ${Vergleich.rustPort})`);
    return 0;
  }

  stop() {
    for (const child of this.children) child.kill('SIGTERM');
    rmSync(this.temp, { recursive: true, force: true });
  }
}

process.exitCode = await new Vergleich(process.env).run();
