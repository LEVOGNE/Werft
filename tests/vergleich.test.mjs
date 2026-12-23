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
    this.temp = mkdtempSync(join(tmpdir(), 'werft-vergleich-'));
    this.wurzel = { python: this.tree('wurzel-python'), rust: this.tree('wurzel-rust') };
  }

  tree(name) {
    const wurzel = join(this.temp, name);
    cpSync(join(Vergleich.root, 'tests', 'beispiele', 'lage', 'wurzel'), wurzel, { recursive: true });
    const status = join(wurzel, 'srv', 'pruef', 'projekte', 'beispiel', 'target', 'strecke');
    mkdirSync(status, { recursive: true });
    copyFileSync(join(Vergleich.root, 'tests', 'beispiele', 'lage', 'projekt-status.json'), join(status, 'status.json'));
    for (const briefkasten of ['wunsch', 'entscheidung']) mkdirSync(join(wurzel, 'srv', 'auftrag', briefkasten), { recursive: true });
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
    this.check('POST über 131072 Bytes: 413 oder abgebrochene Verbindung auf beiden Seiten', oversize.every((answer) => answer.status === 413 || answer.status === 403 || answer.error), oversize.map((answer) => answer.status ?? answer.error).join(', '));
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
        else if (entry.isFile()) files.set(inner, readFileSync(join(wurzel, inner), 'utf8'));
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
    for (const [path, text] of [...after.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
      if (before.get(path) !== text) result[path.replace(Vergleich.letterPattern, '/<brief>.json')] = this.unifyText(text, known, wurzel);
    }
    for (const path of [...before.keys()].sort()) if (!after.has(path)) result[path.replace(Vergleich.letterPattern, '/<brief>.json')] = null;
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

  async write(label, path, headers, body) {
    const sides = [['python', Vergleich.pythonPort], ['rust', Vergleich.rustPort]];
    const before = Object.fromEntries(sides.map(([side]) => [side, this.capture(this.wurzel[side])]));
    const answers = {};
    for (const [side, port] of sides) answers[side] = await this.post(port, path, headers, body, '127.0.0.2');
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
    for (const file of names) this.check(`${name}: Datei ${file}`, files.python[file] === files.rust[file], `\n  Python ${JSON.stringify(files.python[file])}\n  Rust   ${JSON.stringify(files.rust[file])}`);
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
