import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

class Ordnung {
  static layers = { Foundation: 1, Storage: 2, Domain: 3, Language: 4, Interface: 5, Control: 6 };
  static command = /^[a-z][a-z0-9_]*\.[a-z]+$/;
  static sources = [
    ['js', ['static/app.js', 'starter/app.js', 'strecke/seite/app.js']],
    ['py', ['main.py', 'server-python/main.py', 'strecke/strecke.py']],
    ['rs', ['src/main.rs', 'server-rust/src/main.rs']],
    ['rs', ['wasm/src/lib.rs', 'wasm-rust/src/lib.rs']]
  ];

  constructor(argv) {
    const [, script, root] = argv;
    this.root = resolve(root || join(dirname(fileURLToPath(import.meta.url)), '..'));
    this.script = script;
    this.fail = [];
    this.count = 0;
  }

  check(name, ok, detail = '') {
    this.count += 1;
    if (!ok) this.fail.push(`${name}${detail ? `: ${detail}` : ''}`);
  }

  files() {
    return Ordnung.sources.flatMap(([kind, paths]) => paths.map((path) => [kind, path, join(this.root, path)]).filter(([, , full]) => existsSync(full)));
  }

  static matches(text, pattern) {
    return Array.from(text.matchAll(pattern));
  }

  static template(name) {
    return name.replace(/\{[^}]+\}/g, 'x');
  }

  chain(path, entries) {
    const levels = new Map();
    const seen = new Set();
    let previous = 0;
    for (const { name, parent, level } of entries) {
      this.check(`${path}: ${name} einmalig`, !seen.has(name));
      seen.add(name);
      let rank = level;
      if (rank === undefined && name === 'Part') rank = 0;
      if (rank === undefined && name in Ordnung.layers) {
        rank = Ordnung.layers[name];
        this.check(`${path}: Schicht ${name} erbt direkt von Part`, parent === 'Part', parent || 'ohne Eltern');
      }
      if (rank === undefined) {
        this.check(`${path}: ${name} erbt von einer Schicht`, Boolean(parent) && parent !== 'Part' && levels.has(parent), parent || 'ohne Eltern');
        rank = levels.get(parent) ?? -1;
      }
      levels.set(name, rank);
      if (name === 'Part' || name in Ordnung.layers) continue;
      this.check(`${path}: ${name} steht in der Kette von unten nach oben`, rank >= previous, `Schicht ${rank} nach Schicht ${previous}`);
      previous = Math.max(previous, rank);
    }
    this.check(`${path}: Wurzel Part vorhanden`, levels.has('Part') || entries.length === 0);
  }

  js(path, text) {
    const entries = Ordnung.matches(text, /^class (\w+)(?: extends (\w+))? \{/gm).map(([, name, parent]) => ({ name, parent }));
    for (const [, name, level] of Ordnung.matches(text, /^class (\w+) extends Part \{\n\s+static level = (\d);/gm)) {
      this.check(`${path}: ${name} hat Schicht ${Ordnung.layers[name]}`, Ordnung.layers[name] === Number(level), level);
    }
    this.chain(path, entries);
    const defined = new Set(Ordnung.matches(text, /'([a-z][a-z0-9_]*\.[a-z]+)':/g).map(([, name]) => name));
    const used = [/action: '([^']+)'/g, /closeButton\('([^']+)'/g, /data-action="([^"]+)"/g].flatMap((pattern) => Ordnung.matches(text, pattern).map(([, name]) => name));
    for (const name of new Set(used)) {
      this.check(`${path}: Befehl ${name} nach bereich.verb`, Ordnung.command.test(name));
      this.check(`${path}: Befehl ${name} im Register`, defined.has(name));
    }
  }

  py(path, text) {
    const entries = Ordnung.matches(text, /^class (\w+)(?:\(([^)]*)\))?:/gm).map(([, name, bases]) => ({ name, parent: bases ? bases.split(',')[0].trim() : '' }));
    for (const [, name, level] of Ordnung.matches(text, /^class (\w+)\(Part\):\n\s+LEVEL = (\d)/gm)) {
      this.check(`${path}: ${name} hat Schicht ${Ordnung.layers[name]}`, Ordnung.layers[name] === Number(level), level);
    }
    this.chain(path, entries);
    for (const [, name] of Ordnung.matches(text, /Command\(\s*f?"([^"]+)"/g)) {
      this.check(`${path}: Befehl ${name} nach bereich.verb`, Ordnung.command.test(Ordnung.template(name)));
    }
  }

  rs(path, text) {
    const levels = new Map();
    for (const [, layer, rank, names] of Ordnung.matches(text, /^parts!\((\w+) = (\d): ([^)]*)\);/gm)) {
      this.check(`${path}: parts!(${layer}) mit Schicht ${Ordnung.layers[layer]}`, Ordnung.layers[layer] === Number(rank), rank);
      for (const name of names.split(',').map((item) => item.trim()).filter(Boolean)) levels.set(name, Number(rank));
    }
    for (const [, name, rank] of Ordnung.matches(text, /^impl(?:<[^>]*>)? Part for (\w+)(?:<[^>]*>)? \{\n\s+type Level = Tier<(\d)>;/gm)) levels.set(name, Number(rank));
    const entries = Ordnung.matches(text, /^(?:pub(?:\([^)]*\))? )?(?:struct|enum) (\w+)/gm).map(([, name]) => name).filter((name) => name !== 'Tier');
    for (const name of entries) this.check(`${path}: ${name} gehört zu einer Schicht`, levels.has(name));
    this.chain(path, [{ name: 'Part', parent: '' }, ...entries.map((name) => ({ name, parent: 'Schicht', level: levels.get(name) ?? -1 }))]);
    for (const [, name] of Ordnung.matches(text, /Command::new\(\s*(?:format!\(\s*)?"([^"]+)"/g)) {
      this.check(`${path}: Befehl ${name} nach bereich.verb`, Ordnung.command.test(Ordnung.template(name)));
    }
  }

  run() {
    const files = this.files();
    this.check('Quelldateien gefunden', files.length > 0, this.root);
    for (const [kind, path, full] of files) this[kind](path, readFileSync(full, 'utf8'));
    if (this.fail.length) {
      console.log(`FEHLER ${this.fail.length}/${this.count}:\n- ${this.fail.join('\n- ')}`);
      return 1;
    }
    console.log(`OK: ${this.count}/${this.count} Ordnungsprüfungen (${files.map(([, path]) => path).join(', ')})`);
    return 0;
  }
}

process.exitCode = new Ordnung(process.argv).run();
