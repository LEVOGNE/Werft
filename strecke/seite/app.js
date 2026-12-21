class Part {
  static level = 0;
  static rules = [];

  static log(event, detail = '') {
    Log.write(this.name, event, detail);
  }

  static broken(subject) {
    return this.rules.filter((rule) => !rule.holds(subject)).map((rule) => rule.text);
  }

  get commands() {
    return {};
  }
}

class Foundation extends Part {
  static level = 1;
}

class Rule extends Foundation {
  constructor(text, test) {
    super();
    this.text = text;
    this.test = test;
  }

  holds(subject) {
    try {
      return Boolean(this.test(subject));
    } catch {
      return false;
    }
  }
}

class Log extends Foundation {
  static size = 200;
  static entries = [];

  static write(source, event, detail = '') {
    const entry = { at: Date.now(), source, event, detail: String(detail) };
    Log.entries.push(entry);
    if (Log.entries.length > Log.size) Log.entries.shift();
    if (Env.development) console.info(`${source} ${event}`, entry.detail);
  }
}

class Dom extends Foundation {
  static blockedAttrs = /^(on.*|style|title)$/i;
  static urlAttrs = /^(href|src|action|formaction)$/i;
  static safeUrl = /^(https?:|mailto:|tel:|\/|\.\/|\.\.\/|#|\?|[^:]*$)/i;
  static fieldDefaults = { autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off' };
  static mediaDefaults = { playsinline: true, disablepictureinpicture: true, disableremoteplayback: true, controlslist: 'nodownload nofullscreen noremoteplayback' };
  static defaults = { input: Dom.fieldDefaults, textarea: Dom.fieldDefaults, form: { novalidate: true, autocomplete: 'off' }, video: Dom.mediaDefaults, audio: Dom.mediaDefaults };

  static el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    const merged = { ...(Dom.defaults[String(tag).toLowerCase()] || {}), ...attrs };
    if (merged.placeholder && !merged['aria-label']) merged['aria-label'] = merged.placeholder;
    for (const [key, value] of Object.entries(merged)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'text') node.textContent = String(value);
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key === 'class') node.className = value;
      else if (Dom.blockedAttrs.test(key)) continue;
      else if (Dom.urlAttrs.test(key) && !Dom.safeUrl.test(String(value).trim())) continue;
      else node.setAttribute(key, value === true ? '' : String(value));
    }
    for (const child of [].concat(children)) {
      if (child === null || child === undefined) continue;
      node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  static svg(tag, attrs = {}, children = []) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || Dom.blockedAttrs.test(key)) continue;
      node.setAttribute(key, key === 'class' ? value : String(value));
    }
    for (const child of [].concat(children)) if (child) node.append(child);
    return node;
  }

  static clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  static morph(parent, next) {
    const items = next.filter((item) => item !== null && item !== undefined).map((item) => (typeof item === 'string' ? document.createTextNode(item) : item));
    items.forEach((item, index) => {
      const old = parent.childNodes[index];
      if (!old) parent.append(item);
      else if (Dom.alike(old, item)) Dom.adopt(old, item);
      else old.replaceWith(item);
    });
    while (parent.childNodes.length > items.length) parent.lastChild.remove();
    return parent;
  }

  static alike(old, item) {
    if (old.nodeType !== item.nodeType) return false;
    if (old.nodeType !== Node.ELEMENT_NODE) return true;
    return old.namespaceURI === item.namespaceURI && old.tagName === item.tagName && old.getAttribute('data-hold') === item.getAttribute('data-hold');
  }

  static adopt(old, item) {
    if (old.nodeType !== Node.ELEMENT_NODE) {
      if (old.nodeValue !== item.nodeValue) old.nodeValue = item.nodeValue;
      return;
    }
    for (const { name } of Array.from(old.attributes)) if (!item.hasAttribute(name)) old.removeAttribute(name);
    for (const { name, value } of Array.from(item.attributes)) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
    Dom.morph(old, Array.from(item.childNodes));
  }

  static closest(event, selector = '[data-action]') {
    return event.target instanceof Element ? event.target.closest(selector) : null;
  }
}

class Tokens extends Foundation {
  static cache = new Map();

  static get(name) {
    if (Tokens.cache.has(name)) return Tokens.cache.get(name);
    const value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    if (value) Tokens.cache.set(name, value);
    return value;
  }

  static ms(name) {
    const raw = Tokens.get(name);
    if (raw.endsWith('ms')) return parseFloat(raw) || 0;
    if (raw.endsWith('s')) return (parseFloat(raw) || 0) * 1000;
    return parseFloat(raw) || 0;
  }
}

class Media extends Foundation {
  static lists = new Map();

  static query(q) {
    if (!Media.lists.has(q)) Media.lists.set(q, window.matchMedia(q));
    return Media.lists.get(q);
  }

  static matches(q) {
    return Media.query(q).matches;
  }
}

class Device extends Foundation {
  static osNames = { ios: 'iOS', ipados: 'iPadOS', android: 'Android', tizen: 'Tizen', webos: 'webOS', macos: 'macOS', windows: 'Windows', chromeos: 'ChromeOS', linux: 'Linux', unknown: 'Unbekannt' };
  static browserNames = { safari: 'Safari', chrome: 'Chrome', edge: 'Edge', firefox: 'Firefox', samsung: 'Samsung Internet', opera: 'Opera', uc: 'UC Browser', yandex: 'Yandex', huawei: 'Huawei Browser', miui: 'Mi Browser', unknown: 'Unbekannt' };
  static engineNames = { webkit: 'WebKit', blink: 'Blink', gecko: 'Gecko', unknown: 'Unbekannt' };
  static formNames = { phone: 'Smartphone', tablet: 'Tablet', desktop: 'Desktop', tv: 'TV' };
  static tvPattern = /SMART-TV|SmartTV|Tizen|Web0S|webOS|BRAVIA|NetCast|HbbTV|AFT[A-Z]|CrKey|GoogleTV|Android ?TV|Roku|PlayStation|Xbox/i;
  static sizes = [[600, 'compact'], [840, 'medium'], [Infinity, 'expanded']];
  static browsers = [
    ['edge', /(?:Edg|EdgA|EdgiOS)\/(\d+)/],
    ['opera', /(?:OPR|OPT)\/(\d+)/],
    ['samsung', /SamsungBrowser\/(\d+)/],
    ['uc', /UCBrowser\/(\d+)/],
    ['yandex', /YaBrowser\/(\d+)/],
    ['huawei', /HuaweiBrowser\/(\d+)/],
    ['miui', /MiuiBrowser\/(\d+)/],
    ['firefox', /(?:Firefox|FxiOS)\/(\d+)/],
    ['chrome', /(?:Chrome|CriOS)\/(\d+)/],
    ['safari', /Version\/(\d+)[^]*Safari\//]
  ];
  static inAppPattern = /FBAN|FBAV|Instagram|Line\/|MicroMessenger|TikTok|Snapchat|; wv\)/;
  static watched = ['(pointer: coarse)', '(hover: hover)', '(display-mode: standalone)', '(prefers-reduced-motion: reduce)'];
  static listeners = new Set();
  static current = null;
  static frame = 0;

  static get ua() {
    return navigator.userAgent || '';
  }

  static get touchPoints() {
    return navigator.maxTouchPoints || 0;
  }

  static get info() {
    if (!Device.current) Device.current = Device.detect();
    return Device.current;
  }

  static get label() {
    const { browser, os } = Device.info;
    return `${Device.browserNames[browser]} auf ${Device.osNames[os]}`.slice(0, 40);
  }

  static os(ua, touchPoints) {
    if (/iPad/.test(ua) || (/Macintosh/.test(ua) && touchPoints > 1 && !navigator.userAgentData)) return 'ipados';
    if (/iPhone|iPod/.test(ua)) return 'ios';
    if (/Tizen/.test(ua)) return 'tizen';
    if (/Web0S|webOS/.test(ua)) return 'webos';
    if (/Android/.test(ua)) return 'android';
    if (/CrOS/.test(ua)) return 'chromeos';
    if (/Windows/.test(ua)) return 'windows';
    if (/Macintosh|Mac OS X/.test(ua)) return 'macos';
    if (/Linux/.test(ua)) return 'linux';
    return 'unknown';
  }

  static browser(ua) {
    for (const [name, pattern] of Device.browsers) {
      const match = ua.match(pattern);
      if (match) return { name, version: parseInt(match[1], 10) || 0 };
    }
    return { name: 'unknown', version: 0 };
  }

  static engine(ua, os, browser) {
    if (os === 'ios' || os === 'ipados' || browser === 'safari') return 'webkit';
    if (browser === 'firefox') return 'gecko';
    if (/Chrome\//.test(ua)) return 'blink';
    if (/AppleWebKit/.test(ua)) return 'webkit';
    return 'unknown';
  }

  static form(ua, os) {
    if (Device.tvPattern.test(ua)) return 'tv';
    if (os === 'ios') return 'phone';
    if (os === 'ipados') return 'tablet';
    if (os === 'android') return /Mobile/.test(ua) ? 'phone' : 'tablet';
    return 'desktop';
  }

  static parse(ua, touchPoints) {
    const os = Device.os(ua, touchPoints);
    const browser = Device.browser(ua);
    const engine = Device.engine(ua, os, browser.name);
    const form = Device.form(ua, os);
    return {
      os,
      osName: Device.osNames[os],
      browser: browser.name,
      browserName: Device.browserNames[browser.name],
      version: browser.version,
      engine,
      engineName: Device.engineNames[engine],
      form,
      formName: Device.formNames[form],
      inApp: Device.inAppPattern.test(ua)
    };
  }

  static get lowPower() {
    const connection = navigator.connection;
    const memory = navigator.deviceMemory;
    const cores = navigator.hardwareConcurrency;
    return Boolean(connection && connection.saveData) || (typeof memory === 'number' && memory <= 2) || (typeof cores === 'number' && cores <= 2);
  }

  static size(width) {
    return Device.sizes.find(([limit]) => width < limit)[1];
  }

  static screen() {
    const width = Math.round(window.innerWidth || document.documentElement.clientWidth || 0);
    const height = Math.round(window.innerHeight || document.documentElement.clientHeight || 0);
    const dpr = Math.round((window.devicePixelRatio || 1) * 100) / 100;
    return {
      width,
      height,
      dpr,
      physical: `${Math.round((window.screen ? window.screen.width : width) * dpr)}×${Math.round((window.screen ? window.screen.height : height) * dpr)}`,
      orientation: width >= height ? 'landscape' : 'portrait',
      size: Device.size(width)
    };
  }

  static hardware() {
    const connection = navigator.connection || null;
    return {
      cores: typeof navigator.hardwareConcurrency === 'number' ? navigator.hardwareConcurrency : null,
      memory: typeof navigator.deviceMemory === 'number' ? navigator.deviceMemory : null,
      network: connection && connection.effectiveType ? connection.effectiveType : null,
      saveData: Boolean(connection && connection.saveData)
    };
  }

  static tier(base, hardware) {
    if (Device.lowPower || base.form === 'tv') return 'low';
    const small = (hardware.cores !== null && hardware.cores <= 4) || (hardware.memory !== null && hardware.memory <= 3);
    if (base.form === 'phone' && small) return 'low';
    if (base.form === 'desktop' && (hardware.cores === null || hardware.cores >= 8)) return 'high';
    return 'mid';
  }

  static detect() {
    const base = Device.parse(Device.ua, Device.touchPoints);
    const hardware = Device.hardware();
    const screen = Device.screen();
    return {
      ...base,
      input: Media.matches('(pointer: coarse)') ? 'touch' : 'mouse',
      hover: Media.matches('(hover: hover)'),
      standalone: Media.matches('(display-mode: standalone)') || navigator.standalone === true,
      lowPower: Device.lowPower,
      dpr: screen.dpr,
      screen,
      hardware,
      tier: Device.tier(base, hardware)
    };
  }

  static apply() {
    const info = Device.info;
    const root = document.documentElement;
    Object.assign(root.dataset, { os: info.os, browser: info.browser, engine: info.engine, form: info.form, input: info.input, perf: info.lowPower ? 'low' : 'normal', tier: info.tier, size: info.screen.size, orientation: info.screen.orientation, hover: info.hover ? 'yes' : 'no' });
    root.toggleAttribute('data-standalone', info.standalone);
    root.toggleAttribute('data-inapp', info.inApp);
  }

  static init() {
    Device.apply();
    for (const q of Device.watched) Media.query(q).addEventListener('change', () => Device.refresh());
    if (navigator.connection && typeof navigator.connection.addEventListener === 'function') navigator.connection.addEventListener('change', () => Device.refresh());
    window.addEventListener('resize', () => Device.resized(), { passive: true });
  }

  static resized() {
    cancelAnimationFrame(Device.frame);
    Device.frame = requestAnimationFrame(() => {
      const before = Device.info.screen;
      const now = Device.screen();
      if (now.size === before.size && now.orientation === before.orientation && now.dpr === before.dpr) {
        Device.current.screen = now;
        return;
      }
      Device.refresh();
    });
  }

  static refresh() {
    Device.current = Device.detect();
    Device.apply();
    for (const listener of Device.listeners) listener(Device.current);
  }

  static onChange(listener) {
    Device.listeners.add(listener);
    return () => Device.listeners.delete(listener);
  }
}

class Compat extends Foundation {
  static rules = [
    new Rule('dialog', () => typeof HTMLDialogElement === 'function' && typeof HTMLDialogElement.prototype.showModal === 'function'),
    new Rule('animate', () => typeof Element.prototype.animate === 'function'),
    new Rule('dvh', () => CSS.supports('height', '100dvh')),
    new Rule('overscroll', () => CSS.supports('overscroll-behavior', 'none')),
    new Rule('color-mix', () => CSS.supports('color', 'color-mix(in srgb, red 50%, blue)')),
    new Rule('hasOwn', () => typeof Object.hasOwn === 'function'),
    new Rule('replaceChildren', () => typeof Element.prototype.replaceChildren === 'function'),
    new Rule('ResizeObserver', () => typeof ResizeObserver === 'function')
  ];
  static backKeys = new Set(['GoBack', 'BrowserBack', 'XF86Back']);
  static backCodes = new Set([461, 10009]);
  static isoLocal = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?$/;
  static german = /^(\d{1,2})\.(\d{1,2})\.(\d{4})(?:,?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/;
  static frame = 0;
  static height = 0;
  static result = null;

  static get missing() {
    if (!Compat.result) Compat.result = Compat.broken(window);
    return Compat.result;
  }

  static get supported() {
    return Compat.missing.length === 0;
  }

  static get painted() {
    return performance.getEntriesByName('first-contentful-paint').length > 0;
  }

  static init() {
    window.addEventListener('scroll', () => window.scrollTo(0, 0), { passive: true });
    const viewport = window.visualViewport;
    if (viewport) viewport.addEventListener('resize', () => Compat.resize(viewport), { passive: true });
    window.addEventListener('keydown', (event) => Compat.back(event), true);
  }

  static back(event) {
    if (!Compat.backKeys.has(event.key) && !Compat.backCodes.has(event.keyCode)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    (document.activeElement || document.body).dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true }));
  }

  static resize(viewport) {
    cancelAnimationFrame(Compat.frame);
    Compat.frame = requestAnimationFrame(() => {
      const height = Math.round(viewport.height);
      if (height === Compat.height) return;
      Compat.height = height;
      document.documentElement.style.setProperty('--app-h', `${height}px`);
    });
  }

  static local(year, month, day, hour = 0, minute = 0, second = 0) {
    const values = [year, month, day, hour, minute, second].map((part) => parseInt(part || '0', 10));
    const [y, m, d, h, min, s] = values;
    const date = new Date(y, m - 1, d, h, min, s);
    const exact = date.getFullYear() === y && date.getMonth() === m - 1 && date.getDate() === d && date.getHours() === h && date.getMinutes() === min;
    return exact ? date : null;
  }

  static date(value) {
    if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
    if (typeof value === 'number') return Compat.date(new Date(value));
    if (typeof value !== 'string') return null;
    const text = value.trim();
    const iso = text.match(Compat.isoLocal);
    if (iso) return Compat.local(...iso.slice(1));
    const german = text.match(Compat.german);
    if (german) return Compat.local(german[3], german[2], german[1], german[4], german[5], german[6]);
    return Compat.date(new Date(text));
  }

  static showUnsupported() {
    const target = document.querySelector('[data-role="page"]') || document.body;
    Dom.clear(target);
    target.append(Dom.el('div', { class: 'empty', role: 'alert' }, [
      Dom.el('p', { class: 'empty__title', text: 'Dieser Browser wird nicht unterstützt' }),
      Dom.el('p', { text: 'Bitte aktualisiere deinen Browser oder öffne die App in einem aktuellen Safari, Chrome, Edge oder Firefox.' })
    ]));
  }
}

class BackGesture extends Foundation {
  static stack = [];
  static armed = false;
  static leaving = false;
  static bound = false;
  static onRoute = null;

  static bind() {
    if (BackGesture.bound) return;
    BackGesture.bound = true;
    if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
    window.addEventListener('popstate', () => BackGesture.onPop());
  }

  static push(onBack) {
    BackGesture.bind();
    const entry = { onBack };
    BackGesture.stack.push(entry);
    BackGesture.sync();
    return entry;
  }

  static release(entry) {
    const index = BackGesture.stack.indexOf(entry);
    if (index === -1) return;
    BackGesture.stack.splice(index, 1);
    BackGesture.sync();
  }

  static drop() {
    const armed = BackGesture.armed && !BackGesture.leaving;
    BackGesture.stack = [];
    if (armed) BackGesture.armed = false;
    return armed;
  }

  static sync() {
    if (BackGesture.leaving) return;
    if (BackGesture.stack.length && !BackGesture.armed) {
      history.pushState({ layer: true }, '');
      BackGesture.armed = true;
    } else if (!BackGesture.stack.length && BackGesture.armed) {
      BackGesture.leaving = true;
      history.back();
    }
  }

  static onPop() {
    if (BackGesture.leaving) {
      BackGesture.leaving = false;
      BackGesture.armed = false;
      BackGesture.sync();
      return;
    }
    if (!BackGesture.armed) {
      if (BackGesture.onRoute) BackGesture.onRoute();
      return;
    }
    BackGesture.armed = false;
    const entry = BackGesture.stack.pop();
    if (entry) entry.onBack();
    BackGesture.sync();
  }
}

class Env extends Foundation {
  static localHosts = new Set(['', 'localhost', '127.0.0.1', '::1', '[::1]']);
  static privateHost = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|\.(local|localhost|test)$/;

  static get development() {
    const host = location.hostname;
    return Env.localHosts.has(host) || Env.privateHost.test(host);
  }
}

class BrowserLock extends Foundation {
  static textTypes = new Set(['', 'text', 'search', 'email', 'password', 'tel', 'url', 'number']);
  static editKeys = new Set(['Backspace', 'Delete', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End', 'Shift', 'CapsLock', 'Meta', 'Control', 'AltGraph', 'Dead', 'Process', 'Unidentified']);
  static editShortcuts = new Set(['a', 'c', 'v', 'x', 'z', 'y']);
  static devtoolsCodes = new Set(['KeyI', 'KeyJ', 'KeyC']);
  static blocked = ['contextmenu', 'dragstart', 'dragover', 'drop', 'webkitmouseforcewillbegin', 'webkitmouseforcedown', 'gesturestart', 'gesturechange', 'gestureend'];

  constructor() {
    super();
    this.bind();
  }

  bind() {
    const capture = { capture: true };
    const active = { capture: true, passive: false };
    document.addEventListener('keydown', (e) => { if (!this.allowsKey(e)) e.preventDefault(); }, capture);
    document.addEventListener('cancel', (e) => e.preventDefault(), capture);
    for (const type of BrowserLock.blocked) document.addEventListener(type, (e) => e.preventDefault(), active);
    for (const type of ['mousedown', 'auxclick']) document.addEventListener(type, (e) => { if (e.button === 1) e.preventDefault(); }, capture);
    document.addEventListener('click', (e) => { if (this.isModifiedLink(e)) e.preventDefault(); }, capture);
    document.addEventListener('wheel', (e) => { if (e.ctrlKey) e.preventDefault(); }, active);
    document.addEventListener('touchstart', () => {}, { capture: true, passive: true });
  }

  isModifiedLink(e) {
    return (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) && e.target instanceof Element && e.target.closest('a') !== null;
  }

  field(target) {
    if (!(target instanceof Element)) return null;
    const el = target.closest('input, textarea, [contenteditable="true"]');
    if (el instanceof HTMLInputElement && !BrowserLock.textTypes.has((el.getAttribute('type') || '').toLowerCase())) return null;
    return el;
  }

  isDevKey(e) {
    if (!Env.development) return false;
    const code = e.code || '';
    if (code === 'F12') return true;
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && code === 'KeyR') return true;
    return BrowserLock.devtoolsCodes.has(code) && ((e.metaKey && e.altKey) || (e.ctrlKey && e.shiftKey));
  }

  allowsKey(e) {
    const key = e.key || '';
    if (this.isDevKey(e)) return true;
    if (e.isComposing) return true;
    const field = this.field(e.target);
    if (!field) return false;
    const altGraph = (typeof e.getModifierState === 'function' && e.getModifierState('AltGraph')) || (e.ctrlKey && e.altKey);
    if ((e.metaKey || e.ctrlKey) && !(altGraph && key.length === 1)) {
      return BrowserLock.editShortcuts.has(key.toLowerCase()) || key.startsWith('Arrow') || key === 'Backspace' || key === 'Delete';
    }
    if (key === 'Enter') return !(field instanceof HTMLInputElement);
    if (BrowserLock.editKeys.has(key)) return true;
    return key.length === 1;
  }
}

class Animate extends Foundation {
  static running = new WeakMap();

  static get reduced() {
    return Media.matches('(prefers-reduced-motion: reduce)') || Device.info.lowPower;
  }

  static ms(token) {
    const value = Tokens.ms(Animate.reduced ? '--dur-instant' : token);
    return value > 0 ? value : Tokens.ms('--dur-base');
  }

  static easing(token) {
    const value = Tokens.get(token) || Tokens.get('--ease-standard');
    return value.startsWith('cubic-bezier') || value.startsWith('linear') ? value : 'ease';
  }

  static stop(el) {
    const current = Animate.running.get(el);
    if (!current) return;
    Animate.running.delete(el);
    current.cancel();
  }

  static run(el, keyframes, { duration, easing, delay = 0 }) {
    if (!(el instanceof Element)) return Promise.resolve(false);
    Animate.stop(el);
    if (!el.isConnected || duration <= 0) return Promise.resolve(true);
    let animation;
    try {
      animation = el.animate(keyframes, { duration, easing, delay, fill: 'both' });
    } catch {
      return Promise.resolve(true);
    }
    Animate.running.set(el, animation);
    return animation.finished.then(
      () => {
        if (Animate.running.get(el) !== animation) return false;
        Animate.running.delete(el);
        animation.cancel();
        return true;
      },
      () => false
    );
  }

  static show(el, { duration = '--dur-base', y = 0, scale = 1, delay = 0 } = {}) {
    if (!(el instanceof Element)) return Promise.resolve(false);
    el.hidden = false;
    const moving = !Animate.reduced && (y !== 0 || scale !== 1);
    const from = { opacity: 0, transform: moving ? `translateY(${y}px) scale(${scale})` : 'none' };
    const to = { opacity: 1, transform: 'none' };
    return Animate.run(el, [from, to], { duration: Animate.ms(duration), easing: Animate.easing('--ease-enter'), delay });
  }

  static hide(el, { duration = '--dur-fast' } = {}) {
    if (!(el instanceof Element)) return Promise.resolve(false);
    if (el.hidden) return Promise.resolve(true);
    return Animate.run(el, [{ opacity: 1 }, { opacity: 0 }], { duration: Animate.ms(duration), easing: Animate.easing('--ease-exit') }).then((done) => {
      if (done) el.hidden = true;
      return done;
    });
  }

  static collapse(el, open, { duration = '--dur-base' } = {}) {
    if (!(el instanceof Element)) return Promise.resolve(false);
    if (open) el.hidden = false;
    const height = el.scrollHeight;
    const frames = open ? [{ height: '0px' }, { height: `${height}px` }] : [{ height: `${height}px` }, { height: '0px' }];
    el.style.overflow = 'hidden';
    return Animate.run(el, frames, { duration: Animate.ms(duration), easing: Animate.easing('--ease-standard') }).then((done) => {
      if (!Animate.running.has(el)) el.style.overflow = '';
      if (done && !open) el.hidden = true;
      return done;
    });
  }

  static stagger(list, { duration = '--dur-base', y = 8, step = 30, max = 5 } = {}) {
    const items = Array.from(list).filter((item) => item instanceof Element).slice(0, max);
    return Promise.all(items.map((item, index) => Animate.show(item, { duration, y, delay: Animate.reduced ? 0 : index * step })));
  }
}

class Format extends Foundation {
  static locale = 'de-DE';
  static cache = new Map();
  static types = { number: Intl.NumberFormat, date: Intl.DateTimeFormat, relative: Intl.RelativeTimeFormat };
  static units = [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  static sizes = ['B', 'KB', 'MB', 'GB', 'TB'];

  static formatter(kind, options) {
    const key = `${kind}:${JSON.stringify(options)}`;
    if (!Format.cache.has(key)) Format.cache.set(key, new Format.types[kind](Format.locale, options));
    return Format.cache.get(key);
  }

  static number(value, digits = 0) {
    const number = Number(value);
    if (value === null || value === '' || !Number.isFinite(number)) return '–';
    return Format.formatter('number', { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(number);
  }

  static euro(value) {
    const number = Number(value);
    if (value === null || value === '' || !Number.isFinite(number)) return '–';
    return Format.formatter('number', { style: 'currency', currency: 'EUR' }).format(number);
  }

  static date(value) {
    const date = Compat.date(value);
    return date ? Format.formatter('date', { day: '2-digit', month: '2-digit', year: 'numeric' }).format(date) : '–';
  }

  static time(value) {
    const date = Compat.date(value);
    return date ? Format.formatter('date', { hour: '2-digit', minute: '2-digit' }).format(date) : '–';
  }

  static dateTime(value) {
    const date = Compat.date(value);
    return date ? `${Format.date(date)}, ${Format.time(date)} Uhr` : '–';
  }

  static relative(value, now = Date.now()) {
    const date = Compat.date(value);
    if (!date) return '–';
    const seconds = Math.round((date.getTime() - now) / 1000);
    const [unit, size] = Format.units.find(([, length]) => Math.abs(seconds) >= length) || Format.units[Format.units.length - 1];
    return Format.formatter('relative', { numeric: 'auto' }).format(Math.round(seconds / size), unit);
  }

  static bytes(value) {
    let size = Number(value);
    if (!Number.isFinite(size) || size < 0) return '–';
    let index = 0;
    while (size >= 1024 && index < Format.sizes.length - 1) {
      size /= 1024;
      index += 1;
    }
    return `${Format.number(size, index ? 1 : 0)} ${Format.sizes[index]}`;
  }
}

class Clipboard extends Foundation {
  static async copy(text) {
    const value = String(text);
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(value);
        return true;
      } catch {
        return Clipboard.fallback(value);
      }
    }
    return Clipboard.fallback(value);
  }

  static fallback(value) {
    const area = Dom.el('textarea', { class: 'clipboard', readonly: true, 'aria-hidden': 'true', tabindex: '-1' });
    area.value = value;
    document.body.append(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    area.remove();
    return copied;
  }
}

class Bytes extends Foundation {
  static encode(buffer) {
    let text = '';
    for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  static decode(text) {
    const plain = String(text).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(plain.padEnd(Math.ceil(plain.length / 4) * 4, '='));
    return Uint8Array.from(raw, (char) => char.charCodeAt(0)).buffer;
  }
}

class Storage extends Part {
  static level = 2;
}

class Store extends Storage {
  constructor(prefix) {
    super();
    this.prefix = prefix;
  }

  key(name) {
    return `${this.prefix}:${name}`;
  }

  get(name, fallback = null) {
    try {
      const raw = localStorage.getItem(this.key(name));
      return raw === null ? fallback : JSON.parse(raw);
    } catch {
      return fallback;
    }
  }

  set(name, value) {
    try {
      localStorage.setItem(this.key(name), JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  }

  remove(name) {
    try {
      localStorage.removeItem(this.key(name));
      return true;
    } catch {
      return false;
    }
  }
}

class ApiError extends Storage {
  constructor(status, code, message, fields = {}) {
    super();
    this.message = message;
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

class Api extends Storage {
  static timeout = 15000;
  static retryDelay = 800;
  static maxBody = 2 * 1024 * 1024;
  static encoder = new TextEncoder();
  static csrfPattern = /(?:^|;\s*)(?:__Host-)?csrf=([^;]+)/;
  static fallback = 'Das hat nicht geklappt. Bitte erneut versuchen.';

  constructor(base = '/api') {
    super();
    this.base = base;
    this.pending = new Map();
    this.latest = new Map();
    this.onUnauthorized = null;
  }

  get token() {
    const match = document.cookie.match(Api.csrfPattern);
    return match ? decodeURIComponent(match[1]) : '';
  }

  get(path, options) {
    return this.request('GET', path, undefined, options);
  }

  post(path, body, options) {
    return this.request('POST', path, body, options);
  }

  put(path, body, options) {
    return this.request('PUT', path, body, options);
  }

  patch(path, body, options) {
    return this.request('PATCH', path, body, options);
  }

  delete(path, options) {
    return this.request('DELETE', path, undefined, options);
  }

  asset(path) {
    return fetch(path, { credentials: 'same-origin' });
  }

  upload(path, file, { onProgress = null, timeout = 120000 } = {}) {
    if (!navigator.onLine) return Promise.reject(new ApiError(0, 'offline', 'Keine Internetverbindung.'));
    if (file.size > Api.maxBody) return Promise.reject(new ApiError(413, 'too_large', 'Die Datei ist zu groß.'));
    return new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      request.open('POST', `${this.base}${path}`);
      request.timeout = timeout;
      request.setRequestHeader('Accept', 'application/json');
      request.setRequestHeader('Content-Type', file.type || 'application/octet-stream');
      request.setRequestHeader('X-CSRF-Token', this.token);
      if (onProgress) {
        request.upload.addEventListener('progress', (e) => {
          if (e.lengthComputable) onProgress(e.loaded / e.total);
        });
      }
      request.addEventListener('load', () => {
        let data = null;
        try {
          data = (request.getResponseHeader('content-type') || '').includes('application/json') ? JSON.parse(request.responseText) : null;
        } catch {
          data = null;
        }
        if (request.status >= 200 && request.status < 300) resolve(data);
        else reject(this.failure(request.status, data));
      });
      request.addEventListener('timeout', () => reject(new ApiError(0, 'timeout', 'Der Server antwortet nicht. Bitte erneut versuchen.')));
      request.addEventListener('error', () => reject(new ApiError(0, 'network', 'Server nicht erreichbar. Bitte Verbindung prüfen.')));
      request.send(file);
    });
  }

  static retryable(error) {
    return error.code === 'network' || error.code === 'timeout' || [502, 503, 504].includes(error.status);
  }

  static message(error) {
    return error instanceof ApiError ? error.message : Api.fallback;
  }

  async request(method, path, body, { key = null, timeout = Api.timeout } = {}) {
    const ticket = {};
    if (key) this.latest.set(key, ticket);
    const attempts = method === 'GET' ? 2 : 1;
    try {
      for (let attempt = 1; ; attempt += 1) {
        try {
          return await this.send(method, path, body, key, timeout);
        } catch (error) {
          if (attempt >= attempts || !Api.retryable(error)) throw error;
          Api.log('retry', `${method} ${path} ${error.code}`);
          await new Promise((resolve) => setTimeout(resolve, Api.retryDelay));
          if (key && this.latest.get(key) !== ticket) throw new ApiError(0, 'aborted', 'Abgebrochen.');
        }
      }
    } finally {
      if (key && this.latest.get(key) === ticket) this.latest.delete(key);
    }
  }

  static payload(body) {
    if (body === undefined) return undefined;
    const text = JSON.stringify(body);
    if (text.length * 3 > Api.maxBody && Api.encoder.encode(text).length > Api.maxBody) throw new ApiError(413, 'too_large', 'Die Anfrage ist zu groß.');
    return text;
  }

  async send(method, path, body, key, timeout) {
    if (!navigator.onLine) throw new ApiError(0, 'offline', 'Keine Internetverbindung.');
    const payload = Api.payload(body);
    const controller = new AbortController();
    if (key) {
      const previous = this.pending.get(key);
      if (previous) previous.abort('replaced');
      this.pending.set(key, controller);
    }
    const timer = setTimeout(() => controller.abort('timeout'), timeout);
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (method !== 'GET') headers['X-CSRF-Token'] = this.token;
    try {
      const response = await fetch(`${this.base}${path}`, {
        method,
        headers,
        body: payload,
        credentials: 'same-origin',
        cache: 'no-store',
        signal: controller.signal
      });
      const data = await this.parse(response);
      if (controller.signal.aborted) throw controller.signal.reason === 'timeout' ? new ApiError(0, 'timeout', 'Der Server antwortet nicht. Bitte erneut versuchen.') : new ApiError(0, 'aborted', 'Abgebrochen.');
      if (!response.ok) throw this.failure(response.status, data);
      return data;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (controller.signal.reason === 'timeout') throw new ApiError(0, 'timeout', 'Der Server antwortet nicht. Bitte erneut versuchen.');
      if (controller.signal.aborted) throw new ApiError(0, 'aborted', 'Abgebrochen.');
      throw new ApiError(0, 'network', 'Server nicht erreichbar. Bitte Verbindung prüfen.');
    } finally {
      clearTimeout(timer);
      if (key && this.pending.get(key) === controller) this.pending.delete(key);
    }
  }

  async parse(response) {
    if (response.status === 204) return null;
    if (!(response.headers.get('content-type') || '').includes('application/json')) return null;
    try {
      return await response.json();
    } catch {
      return null;
    }
  }

  failure(status, data) {
    const error = data && typeof data.error === 'object' && data.error ? data.error : {};
    if (status === 401 && error.code === 'unauthorized' && this.onUnauthorized) this.onUnauthorized();
    return new ApiError(status, error.code || 'http', error.message || Api.fallback, error.fields || {});
  }
}

class Connection extends Storage {
  constructor(bar) {
    super();
    this.bar = bar;
    if (!this.bar) return;
    window.addEventListener('online', () => this.sync());
    window.addEventListener('offline', () => this.sync());
    if (!navigator.onLine) this.sync();
  }

  sync() {
    if (navigator.onLine) Animate.hide(this.bar);
    else Animate.show(this.bar, { duration: '--dur-fast' });
  }
}

class Live extends Storage {
  constructor(url, onChange) {
    super();
    this.url = url;
    this.onChange = onChange;
    this.source = null;
  }

  start() {
    if (this.source || typeof EventSource !== 'function') return;
    this.source = new EventSource(this.url);
    this.source.addEventListener('neu', this.onChange);
  }

  stop() {
    if (!this.source) return;
    this.source.close();
    this.source = null;
  }
}

class Interface extends Part {
  static level = 5;
}

class Layout extends Interface {
  static breakpoints = { sm: 640, md: 768, lg: 1024, xl: 1280, '2xl': 1536 };

  static is(name) {
    const width = Layout.breakpoints[name];
    return width !== undefined && Media.matches(`(min-width: ${width}px)`);
  }
}

class Theme extends Interface {
  static modes = ['light', 'dark', 'system'];

  constructor(store) {
    super();
    this.store = store;
    this.mode = 'system';
    this.metas = Array.from(document.querySelectorAll('meta[name="theme-color"]'), (meta) => ({
      meta,
      color: meta.getAttribute('content') || '',
      scheme: (meta.getAttribute('media') || '').includes('dark') ? 'dark' : 'light'
    }));
    this.apply(this.store.get('theme', 'system'), false);
  }

  apply(mode, save = true) {
    if (!Theme.modes.includes(mode)) mode = 'system';
    if (mode === this.mode) return;
    this.mode = mode;
    if (mode === 'system') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.dataset.theme = mode;
    if (save) this.store.set('theme', mode);
    this.syncBrowserColor();
  }

  get effective() {
    if (this.mode !== 'system') return this.mode;
    return Media.matches('(prefers-color-scheme: dark)') ? 'dark' : 'light';
  }

  syncBrowserColor() {
    const forced = this.metas.find((item) => item.scheme === this.mode);
    for (const item of this.metas) item.meta.setAttribute('content', forced ? forced.color : item.color);
  }

  get commands() {
    return { 'theme.toggle': () => this.toggle() };
  }

  toggle() {
    this.apply(this.effective === 'dark' ? 'light' : 'dark');
  }
}

class Layer extends Interface {
  constructor() {
    super();
    this.timers = new Map();
  }

  schedule(key, fn, ms) {
    this.unschedule(key);
    this.timers.set(key, setTimeout(() => {
      this.timers.delete(key);
      fn();
    }, ms));
  }

  unschedule(key) {
    const timer = this.timers.get(key);
    if (timer === undefined) return;
    clearTimeout(timer);
    this.timers.delete(key);
  }

  closeButton(action, className) {
    return Dom.el('button', { class: className, type: 'button', 'aria-label': 'Schließen', dataset: { action }, text: '×' });
  }

  delegate(root) {
    root.addEventListener('click', (e) => {
      const btn = Dom.closest(e);
      if (!btn) return;
      const handler = this.commands[btn.dataset.action];
      if (handler) handler(btn, e);
    });
  }
}

class Modal extends Layer {
  static removed = 'removed';

  constructor() {
    super();
    this.dialog = null;
    this.opener = null;
    this.pending = null;
    this.back = null;
    this.onCancel = null;
    this.onOk = null;
  }

  get isOpen() {
    return this.dialog !== null;
  }

  get commands() {
    return { 'modal.close': () => this.cancel(), 'modal.confirm': () => this.accept() };
  }

  cancel() {
    if (this.onCancel) this.onCancel();
    else this.close();
  }

  accept() {
    if (this.onOk) this.onOk();
  }

  build({ title, body, actions, size, aside = [] }) {
    const close = this.closeButton('modal.close', 'btn btn--ghost btn--icon');
    const header = Dom.el('div', { class: 'modal__header' }, [Dom.el('h2', { class: 'modal__title', text: title }), aside.length ? Dom.el('div', { class: 'modal__tools' }, [...aside, close]) : close]);
    const bodyEl = Dom.el('div', { class: 'modal__body' }, body);
    const footer = Dom.el('div', { class: 'modal__footer' }, actions);
    return Dom.el('dialog', { class: 'modal', dataset: { size } }, [header, bodyEl, footer]);
  }

  actions({ ok, cancel, danger, form = null }) {
    const variant = `btn ${danger ? 'btn--danger' : 'btn--primary'}`;
    return {
      cancelBtn: Dom.el('button', { class: 'btn btn--secondary', type: 'button', dataset: { action: 'modal.close' }, text: cancel }),
      okBtn: form ? Dom.el('button', { class: variant, type: 'submit', form, text: ok }) : Dom.el('button', { class: variant, type: 'button', dataset: { action: 'modal.confirm' }, text: ok })
    };
  }

  open({ title, body = [], actions = [], size = 'md', focus = null, onCancel = null, onOk = null, aside = [] }) {
    this.closeNow();
    this.opener = document.activeElement;
    const dialog = this.build({ title, body, actions, size, aside });
    this.onCancel = onCancel;
    this.onOk = onOk;
    this.dialog = dialog;
    document.body.append(dialog);
    dialog.addEventListener('cancel', (e) => { e.preventDefault(); this.cancel(); });
    dialog.addEventListener('keydown', (e) => { if (e.key === 'Escape') this.cancel(); });
    this.delegate(dialog);
    try {
      dialog.showModal();
    } catch {
      this.closeNow();
      return null;
    }
    this.back = BackGesture.push(() => this.cancel());
    Animate.show(dialog, { duration: '--dur-slow', scale: 0.98 });
    const target = focus || dialog.querySelector('input, textarea, [data-action="modal.confirm"]');
    if (target instanceof HTMLElement) target.focus({ preventScroll: true });
    return dialog;
  }

  closeNow() {
    const dialog = this.dialog;
    if (!dialog) return;
    this.dialog = null;
    const pending = this.pending;
    this.pending = null;
    if (pending) pending();
    if (Popover.current && dialog.contains(Popover.current.panel)) Popover.current.close({ focus: false });
    if (this.back) BackGesture.release(this.back);
    this.back = null;
    Animate.stop(dialog);
    if (dialog.open) dialog.close();
    dialog.remove();
    if (this.opener instanceof HTMLElement && this.opener.isConnected) this.opener.focus({ preventScroll: true });
    this.opener = null;
    this.onCancel = null;
    this.onOk = null;
  }

  close() {
    const dialog = this.dialog;
    if (!dialog) return Promise.resolve(false);
    return Animate.hide(dialog, { duration: '--dur-base' }).then((done) => {
      if (this.dialog === dialog) this.closeNow();
      return done;
    });
  }

  ask({ title, size = 'sm', ok, cancel, danger = false, cancelValue, build, aside = [] }) {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        this.pending = null;
        resolve(value);
        this.close();
      };
      const { body, focus = null, onOk, form = null } = build(finish);
      const { cancelBtn, okBtn } = this.actions({ ok, cancel, danger, form });
      const dialog = this.open({
        title,
        size,
        body,
        actions: [cancelBtn, okBtn],
        aside,
        focus: focus || (danger ? cancelBtn : okBtn),
        onCancel: () => finish(cancelValue),
        onOk
      });
      if (!dialog) {
        finish(cancelValue);
        return;
      }
      this.pending = () => finish(cancelValue);
    });
  }

  confirm({ title, text, ok = 'Bestätigen', cancel = 'Abbrechen', danger = false }) {
    return this.ask({
      title,
      ok,
      cancel,
      danger,
      cancelValue: false,
      build: (finish) => ({ body: [Dom.el('p', { text })], onOk: () => finish(true) })
    });
  }

  form({ title, fields, values = null, ok = 'Speichern', cancel = 'Abbrechen', submit, remove = null }) {
    return this.ask({
      title,
      size: 'md',
      ok,
      cancel,
      cancelValue: null,
      build: (finish) => {
        const element = Form.build(fields);
        const form = new Form(element, { submit: async (data) => finish((await submit(data)) ?? data) });
        if (values) form.fill(values);
        const body = remove ? [element, this.removal(form, remove, finish)] : [element];
        return { body, form: element.id, focus: element.querySelector('input:not([type="hidden"]), textarea, button') };
      }
    });
  }

  removal(form, remove, finish) {
    const button = Dom.el('button', { class: 'btn btn--ghost btn--sm', type: 'button', text: 'Löschen' });
    button.addEventListener('click', async () => {
      if (button.dataset.armed !== 'true') {
        button.dataset.armed = 'true';
        button.className = 'btn btn--danger btn--sm';
        button.textContent = 'Wirklich löschen';
        return;
      }
      button.setAttribute('aria-busy', 'true');
      try {
        await remove();
        finish(Modal.removed);
      } catch (error) {
        button.removeAttribute('aria-busy');
        form.message(Api.message(error));
      }
    });
    return Dom.el('div', { class: 'form-actions' }, [button]);
  }

  prompt({ title, label, value = '', ok = 'Übernehmen', cancel = 'Abbrechen', validate = null }) {
    return this.ask({
      title,
      ok,
      cancel,
      cancelValue: null,
      build: (finish) => {
        const input = Dom.el('input', { class: 'input', type: 'text', id: 'modal-prompt', value, placeholder: label, autocomplete: 'off' });
        const error = Dom.el('p', { class: 'field__error', id: 'modal-prompt-error', hidden: true });
        const field = Dom.el('div', { class: 'field' }, [input, error]);
        const submit = () => {
          let message = null;
          try {
            message = typeof validate === 'function' ? validate(input.value) : null;
          } catch {
            message = 'Eingabe konnte nicht geprüft werden.';
          }
          if (message) {
            error.textContent = message;
            error.hidden = false;
            input.setAttribute('aria-invalid', 'true');
            input.setAttribute('aria-describedby', 'modal-prompt-error');
            input.focus({ preventScroll: true });
            return;
          }
          finish(input.value);
        };
        input.addEventListener('keydown', (e) => {
          if (e.key !== 'Enter') return;
          e.preventDefault();
          submit();
        });
        return { body: [field], focus: input, onOk: submit };
      }
    });
  }
}

class Toast extends Layer {
  static tones = ['info', 'success', 'warning', 'danger'];

  constructor(region) {
    super();
    this.region = region;
    this.max = 3;
    this.durations = { info: 4000, success: 4000, warning: 6000, danger: 0 };
    if (this.region) this.delegate(this.region);
  }

  get commands() {
    return { 'toast.close': (btn) => this.dismiss(btn.closest('.toast')) };
  }

  show(text, tone = 'info') {
    if (!this.region) return null;
    if (!Toast.tones.includes(tone)) tone = 'info';
    const active = Array.from(this.region.children).filter((item) => !item.dataset.leaving);
    for (const old of active.slice(0, Math.max(0, active.length - this.max + 1))) this.dismiss(old);
    const el = Dom.el('div', { class: 'toast', role: tone === 'danger' ? 'alert' : 'status', dataset: { tone } }, [Dom.el('span', { class: 'toast__text', text }), this.closeButton('toast.close', 'toast__close')]);
    this.region.append(el);
    Animate.show(el, { y: 8 });
    const ms = this.durations[tone];
    if (!ms) return el;
    const start = () => this.schedule(el, () => this.dismiss(el), ms);
    const pause = () => this.unschedule(el);
    el.addEventListener('pointerenter', pause);
    el.addEventListener('pointerleave', start);
    el.addEventListener('focusin', pause);
    el.addEventListener('focusout', start);
    start();
    return el;
  }

  dismiss(el) {
    if (!(el instanceof Element)) return Promise.resolve(false);
    this.unschedule(el);
    if (!el.isConnected || el.dataset.leaving) return Promise.resolve(false);
    el.dataset.leaving = 'true';
    return Animate.hide(el).then((done) => {
      if (done) el.remove();
      return done;
    });
  }
}

class View extends Interface {
  constructor(app, params = {}) {
    super();
    this.app = app;
    this.params = params;
  }

  get title() {
    return '';
  }

  async build() {
    return Dom.el('div');
  }

  leave() {}

  refresh() {}
}

class Router extends Interface {
  constructor(app, outlet) {
    super();
    this.app = app;
    this.outlet = outlet;
    this.routes = [];
    this.fallback = View;
    this.view = null;
    this.ticket = 0;
    this.base = document.title;
  }

  add(pattern, view, { auth = false, role = null, params = {} } = {}) {
    const keys = [];
    const source = pattern.replace(/\/:([a-z_]+)/gi, (_, key) => {
      keys.push(key);
      return '/([^/]+)';
    });
    this.routes.push({ view, keys, auth, role, params, regex: new RegExp(`^${source === '/' ? '' : source}/?$`) });
    return this;
  }

  missing(view) {
    this.fallback = view;
    return this;
  }

  start() {
    BackGesture.onRoute = () => this.render();
    BackGesture.bind();
    document.addEventListener('click', (e) => this.intercept(e));
    return this.render();
  }

  intercept(e) {
    if (e.defaultPrevented) return;
    const link = Dom.closest(e, 'a[href]');
    if (!link || link.target || link.hasAttribute('download') || link.hasAttribute('data-external')) return;
    const url = new URL(link.href, location.href);
    if (url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
    e.preventDefault();
    this.go(url.pathname + url.search);
  }

  go(path, { replace = false } = {}) {
    if (this.dismiss()) history.replaceState(null, '', path);
    else if (path !== location.pathname + location.search) history[replace ? 'replaceState' : 'pushState'](null, '', path);
    return this.render();
  }

  dismiss() {
    const layered = BackGesture.drop();
    if (Popover.current) Popover.current.close({ focus: false });
    this.app.ui.modal.closeNow();
    return layered;
  }

  match(path) {
    for (const route of this.routes) {
      const found = path.match(route.regex);
      if (!found) continue;
      try {
        return { route, params: Object.fromEntries(route.keys.map((key, index) => [key, decodeURIComponent(found[index + 1])])) };
      } catch {
        break;
      }
    }
    return { route: { view: this.fallback, auth: false, role: null, params: {} }, params: {} };
  }

  async render() {
    const ticket = ++this.ticket;
    const { route, params } = this.match(location.pathname);
    const user = this.app.auth.account;
    if (route.auth && !user) return this.go(Auth.entry(), { replace: true });
    if (route.role && (!user || user.role !== route.role)) {
      this.app.ui.toast.show('Keine Berechtigung für diese Seite.', 'warning');
      return this.go('/', { replace: true });
    }
    const view = new route.view(this.app, { ...Object.fromEntries(new URLSearchParams(location.search)), ...params, ...route.params });
    let node;
    try {
      node = await view.build();
    } catch (error) {
      node = this.failure(error);
    }
    if (ticket !== this.ticket) {
      view.leave();
      return;
    }
    if (this.view) this.view.leave();
    this.view = view;
    Dom.clear(this.outlet).append(node);
    document.title = view.title ? `${view.title} · ${this.base}` : this.base;
    this.mark();
    const main = this.outlet.closest('.shell-main');
    if (main) main.scrollTop = 0;
    Animate.show(this.outlet, { y: 6 });
  }

  failure(error) {
    Router.log('failure', `${location.pathname} ${error && error.code ? error.code : 'error'}`);
    return UI.failure(error, () => this.render());
  }

  mark() {
    const path = location.pathname;
    for (const link of document.querySelectorAll('a[data-nav]')) {
      const href = link.getAttribute('href');
      const active = href === path || (href !== '/' && path.startsWith(`${href}/`));
      if (active) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
  }
}

class Popover extends Layer {
  static current = null;
  static gap = 4;
  static margin = 8;

  constructor(anchor, panel) {
    super();
    this.anchor = anchor;
    this.panel = panel;
    this.panel.hidden = true;
    this.panel.classList.add('popover');
    this.anchor.setAttribute('aria-expanded', 'false');
    this.shown = false;
    this.back = null;
    this.outside = (e) => {
      if (!this.panel.contains(e.target) && !this.anchor.contains(e.target)) this.close({ focus: false });
    };
    this.drift = (e) => {
      if (!(e.target instanceof Node) || !this.panel.contains(e.target)) this.close({ focus: false });
    };
  }

  get isOpen() {
    return this.shown;
  }

  toggle() {
    if (this.isOpen) this.close();
    else this.open();
  }

  place() {
    const rect = this.anchor.getBoundingClientRect();
    const { innerWidth, innerHeight } = window;
    const below = innerHeight - rect.bottom;
    const up = below < 260 && rect.top > below;
    const left = Math.max(Popover.margin, Math.min(rect.left, innerWidth - Popover.margin - rect.width));
    const values = {
      '--popover-left': `${left}px`,
      '--popover-min-w': `${rect.width}px`,
      '--popover-max-w': `${innerWidth - left - Popover.margin}px`,
      '--popover-max-h': `${Math.max(120, (up ? rect.top : below) - Popover.gap - Popover.margin)}px`,
      '--popover-top': up ? 'auto' : `${rect.bottom + Popover.gap}px`,
      '--popover-bottom': up ? `${innerHeight - rect.top + Popover.gap}px` : 'auto'
    };
    for (const [name, value] of Object.entries(values)) this.panel.style.setProperty(name, value);
    this.panel.dataset.side = up ? 'top' : 'bottom';
    return up;
  }

  open() {
    if (this.isOpen) return;
    if (Popover.current) Popover.current.close({ focus: false });
    Popover.current = this;
    const up = this.place();
    this.shown = true;
    this.anchor.setAttribute('aria-expanded', 'true');
    Animate.show(this.panel, { y: up ? 4 : -4 });
    this.back = BackGesture.push(() => this.close());
    document.addEventListener('pointerdown', this.outside, true);
    document.addEventListener('scroll', this.drift, { capture: true, passive: true });
    window.addEventListener('resize', this.drift, { passive: true });
    this.opened();
  }

  close({ focus = true } = {}) {
    if (!this.isOpen) return;
    if (Popover.current === this) Popover.current = null;
    document.removeEventListener('pointerdown', this.outside, true);
    document.removeEventListener('scroll', this.drift, { capture: true });
    window.removeEventListener('resize', this.drift);
    if (this.back) BackGesture.release(this.back);
    this.back = null;
    this.shown = false;
    Animate.hide(this.panel);
    this.anchor.setAttribute('aria-expanded', 'false');
    if (focus) this.anchor.focus({ preventScroll: true });
  }

  opened() {}

  keep(e) {
    e.preventDefault();
    e.stopPropagation();
  }
}

class Select extends Popover {
  constructor(spec, id) {
    const button = Dom.el('button', { class: 'input select', type: 'button', id, 'aria-haspopup': 'listbox', 'aria-controls': `${id}-list` });
    const list = Dom.el('ul', { class: 'listbox', role: 'listbox', id: `${id}-list`, tabindex: '-1', 'aria-label': spec.label });
    super(button, list);
    this.choices = [...(spec.required ? [] : [{ value: '', label: 'Keine Auswahl' }]), ...(spec.options || [])];
    this.label = spec.label || '';
    this.placeholder = spec.placeholder || Form.placeholder(spec);
    this.input = Dom.el('input', { type: 'hidden', name: spec.name, required: Boolean(spec.required) });
    this.active = 0;
    this.typed = '';
    this.typedAt = 0;
    list.append(...this.choices.map((choice, index) => Dom.el('li', { role: 'option', id: `${id}-option-${index}`, dataset: { index: String(index) }, text: choice.label })));
    this.element = Dom.el('div', { class: 'select-field' }, [button, this.input, list]);
    button.addEventListener('click', () => this.toggle());
    button.addEventListener('keydown', (e) => this.key(e));
    list.addEventListener('keydown', (e) => this.key(e));
    list.addEventListener('click', (e) => {
      const item = e.target.closest('[role="option"]');
      if (item) this.choose(Number(item.dataset.index));
    });
    this.input.addEventListener('change', () => this.show());
    this.input.value = spec.value ?? '';
    this.show();
  }

  get index() {
    return this.choices.findIndex((choice) => choice.value === this.input.value);
  }

  show() {
    const choice = this.choices[this.index];
    const empty = this.input.value === '';
    const shown = empty ? this.placeholder : choice ? choice.label : this.input.value;
    this.anchor.textContent = shown;
    this.anchor.setAttribute('aria-label', empty || !this.label ? shown : `${this.label}: ${shown}`);
    this.anchor.classList.toggle('select--empty', empty);
    for (const item of this.panel.children) item.setAttribute('aria-selected', String(Number(item.dataset.index) === this.index));
  }

  opened() {
    this.move(Math.max(0, this.index));
    this.panel.focus({ preventScroll: true });
  }

  move(index) {
    this.active = Math.max(0, Math.min(this.choices.length - 1, index));
    const item = this.panel.children[this.active];
    for (const option of this.panel.children) option.classList.toggle('is-active', option === item);
    if (!item) return;
    this.panel.setAttribute('aria-activedescendant', item.id);
    const top = item.offsetTop;
    const bottom = top + item.offsetHeight;
    if (top < this.panel.scrollTop) this.panel.scrollTop = top;
    else if (bottom > this.panel.scrollTop + this.panel.clientHeight) this.panel.scrollTop = bottom - this.panel.clientHeight;
  }

  choose(index) {
    const choice = this.choices[index];
    if (!choice) return;
    this.input.value = choice.value;
    this.show();
    this.close();
  }

  key(e) {
    const open = this.isOpen;
    if (e.key === 'Tab') {
      if (open) this.close({ focus: false });
      return;
    }
    const keys = {
      ArrowDown: () => (open ? this.move(this.active + 1) : this.open()),
      ArrowUp: () => (open ? this.move(this.active - 1) : this.open()),
      Home: () => open && this.move(0),
      End: () => open && this.move(this.choices.length - 1),
      Enter: () => (open ? this.choose(this.active) : this.open()),
      ' ': () => (open ? this.choose(this.active) : this.open()),
      Escape: () => this.close()
    };
    if (keys[e.key] && (open || e.key !== 'Escape')) {
      this.keep(e);
      keys[e.key]();
      return;
    }
    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) this.find(e.key.toLowerCase());
  }

  find(letter) {
    const now = Date.now();
    const fresh = now - this.typedAt > 700;
    this.typed = fresh ? letter : this.typed + letter;
    this.typedAt = now;
    const start = (this.isOpen ? this.active : Math.max(0, this.index)) + (fresh ? 1 : 0);
    const count = this.choices.length;
    for (let step = 0; step < count; step += 1) {
      const index = (start + step) % count;
      if (!this.choices[index].label.toLowerCase().startsWith(this.typed)) continue;
      if (this.isOpen) this.move(index);
      else {
        this.input.value = this.choices[index].value;
        this.show();
      }
      return;
    }
  }
}

class DatePicker extends Popover {
  static weekdays = ['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'];
  static invalid = 'Ungültiges Datum.';

  constructor(spec, id) {
    const toggle = Dom.el('button', { class: 'btn btn--secondary btn--icon', type: 'button', 'aria-label': 'Kalender öffnen', 'aria-haspopup': 'dialog', text: '▦' });
    const panel = Dom.el('div', { class: 'calendar', role: 'dialog', 'aria-label': `${spec.label}: Datum wählen` });
    super(toggle, panel);
    this.text = Dom.el('input', { class: 'input', type: 'text', id, inputmode: 'numeric', placeholder: spec.placeholder || `${Form.placeholder(spec)} · TT.MM.JJJJ`, maxlength: 10 });
    this.input = Dom.el('input', { type: 'hidden', name: spec.name, required: Boolean(spec.required) });
    this.month = null;
    this.focus = null;
    this.element = Dom.el('div', { class: 'date-field' }, [this.text, toggle, this.input, panel]);
    toggle.addEventListener('click', () => this.toggle());
    this.text.addEventListener('input', () => this.read());
    this.input.addEventListener('change', () => this.show());
    panel.addEventListener('click', (e) => this.click(e));
    panel.addEventListener('keydown', (e) => this.key(e));
    this.input.value = spec.value ?? '';
    this.show();
  }

  static iso(date) {
    return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
  }

  static parse(text) {
    const german = text.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
    const iso = text.match(/^(\d{4})-(\d{2})-(\d{2})$/);
    if (german) return Compat.local(german[3], german[2], german[1]);
    return iso ? Compat.local(iso[1], iso[2], iso[3]) : null;
  }

  read() {
    const text = this.text.value.trim();
    const date = text ? DatePicker.parse(text) : null;
    this.input.value = date ? DatePicker.iso(date) : '';
    if (text && !date) this.input.dataset.invalid = DatePicker.invalid;
    else delete this.input.dataset.invalid;
  }

  show() {
    const date = DatePicker.parse(this.input.value);
    this.text.value = date ? Format.date(date) : '';
    delete this.input.dataset.invalid;
  }

  opened() {
    const date = DatePicker.parse(this.input.value) || new Date();
    this.focus = new Date(date.getFullYear(), date.getMonth(), date.getDate());
    this.render();
  }

  render() {
    const focus = this.focus;
    const first = new Date(focus.getFullYear(), focus.getMonth(), 1);
    const days = new Date(focus.getFullYear(), focus.getMonth() + 1, 0).getDate();
    const selected = this.input.value;
    const today = DatePicker.iso(new Date());
    const cells = Array.from({ length: (first.getDay() + 6) % 7 }, () => Dom.el('span'));
    for (let day = 1; day <= days; day += 1) {
      const iso = DatePicker.iso(new Date(focus.getFullYear(), focus.getMonth(), day));
      const current = day === focus.getDate();
      cells.push(Dom.el('button', { class: iso === today ? 'calendar__day is-today' : 'calendar__day', type: 'button', tabindex: current ? '0' : '-1', 'aria-pressed': String(iso === selected), 'aria-label': Format.date(iso), dataset: { day: iso }, text: String(day) }));
    }
    Dom.clear(this.panel).append(
      Dom.el('div', { class: 'calendar__head' }, [
        Dom.el('button', { class: 'btn btn--ghost btn--icon', type: 'button', 'aria-label': 'Voriger Monat', dataset: { step: '-1' }, text: '‹' }),
        Dom.el('span', { class: 'calendar__title', text: Format.formatter('date', { month: 'long', year: 'numeric' }).format(first) }),
        Dom.el('button', { class: 'btn btn--ghost btn--icon', type: 'button', 'aria-label': 'Nächster Monat', dataset: { step: '1' }, text: '›' })
      ]),
      Dom.el('div', { class: 'calendar__grid' }, [...DatePicker.weekdays.map((name) => Dom.el('span', { class: 'calendar__weekday', text: name })), ...cells])
    );
    const target = this.panel.querySelector('[tabindex="0"]');
    if (target) target.focus({ preventScroll: true });
  }

  shift(days, months = 0) {
    const focus = this.focus;
    const target = new Date(focus.getFullYear(), focus.getMonth() + months, 1);
    const last = new Date(target.getFullYear(), target.getMonth() + 1, 0).getDate();
    this.focus = months ? new Date(target.getFullYear(), target.getMonth(), Math.min(focus.getDate(), last)) : new Date(focus.getFullYear(), focus.getMonth(), focus.getDate() + days);
    this.render();
  }

  choose(iso) {
    this.input.value = iso;
    this.show();
    this.close({ focus: false });
    this.text.focus({ preventScroll: true });
  }

  click(e) {
    const day = e.target.closest('[data-day]');
    if (day) {
      this.choose(day.dataset.day);
      return;
    }
    const step = e.target.closest('[data-step]');
    if (step) this.shift(0, Number(step.dataset.step));
  }

  key(e) {
    const day = e.target.closest('[data-day]');
    const keys = {
      ArrowLeft: () => this.shift(-1),
      ArrowRight: () => this.shift(1),
      ArrowUp: () => this.shift(-7),
      ArrowDown: () => this.shift(7),
      PageUp: () => this.shift(0, -1),
      PageDown: () => this.shift(0, 1),
      Enter: () => (day ? this.choose(day.dataset.day) : e.target.click()),
      ' ': () => (day ? this.choose(day.dataset.day) : e.target.click()),
      Escape: () => this.close()
    };
    if (!keys[e.key] || (!day && e.key.startsWith('Arrow'))) return;
    this.keep(e);
    keys[e.key]();
  }
}

class Form extends Interface {
  static count = 0;
  static messages = { valueMissing: 'Pflichtfeld.', typeMismatch: 'Bitte gültig ausfüllen.', badInput: 'Zahl erwartet.', stepMismatch: 'Ungültiger Wert.', patternMismatch: 'Ungültiges Format.' };
  static inputs = ['text', 'email', 'password', 'number', 'tel', 'url', 'search'];

  constructor(form, { submit, check = null } = {}) {
    super();
    this.form = form;
    this.submit = submit;
    this.check = check;
    this.busy = false;
    if (!this.form.id) this.form.id = `form-${++Form.count}`;
    this.form.setAttribute('novalidate', '');
    this.form.setAttribute('autocomplete', 'off');
    this.alert = Dom.el('div', { class: 'alert alert--danger', role: 'alert', hidden: true });
    this.form.prepend(this.alert);
    this.form.addEventListener('submit', (e) => {
      e.preventDefault();
      this.send();
    });
    this.form.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || e.isComposing || !(e.target instanceof HTMLInputElement) || e.target.type === 'checkbox') return;
      e.preventDefault();
      this.form.requestSubmit();
    });
  }

  static build(fields, { id = `form-${++Form.count}`, submit = null } = {}) {
    const children = fields.map((spec) => Form.field(spec, id));
    if (fields.some((spec) => spec.required && spec.type !== 'checkbox')) children.push(Dom.el('p', { class: 'field__hint', text: '* Pflichtfeld' }));
    if (submit) children.push(Dom.el('div', { class: 'form-actions' }, [Dom.el('button', { class: 'btn btn--primary', type: 'submit', text: submit })]));
    return Dom.el('form', { id, class: 'stack' }, children);
  }

  static field(spec, formId) {
    const id = `${formId}-${spec.name}`;
    if (spec.type === 'checkbox') {
      return Dom.el('label', { class: 'check' }, [Dom.el('input', { type: 'checkbox', id, name: spec.name, checked: Boolean(spec.value) }), Dom.el('span', { text: spec.label })]);
    }
    const hint = spec.hint ? Dom.el('p', { class: 'field__hint', id: `${id}-hint`, text: spec.hint }) : null;
    const error = Dom.el('p', { class: 'field__error', id: `${id}-error`, hidden: true });
    const control = Form.control(spec, id);
    const target = control.matches('input, textarea') ? control : control.querySelector('input:not([type="hidden"]), button');
    if (target) target.setAttribute('aria-describedby', [hint ? hint.id : '', error.id].filter(Boolean).join(' '));
    return Dom.el('div', { class: 'field' }, [control, hint, error]);
  }

  static placeholder(spec) {
    const name = spec.label || '';
    return spec.required ? `${name} *` : name;
  }

  static control(spec, id) {
    const common = { id, name: spec.name, required: Boolean(spec.required), placeholder: spec.placeholder || Form.placeholder(spec), autocomplete: spec.autocomplete || 'off' };
    if (spec.type === 'textarea') {
      return Dom.el('textarea', { ...common, class: 'textarea', rows: spec.rows || 4, maxlength: spec.max || null, text: spec.value ?? '' });
    }
    if (spec.type === 'select') return new Select(spec, id).element;
    if (spec.type === 'date') return new DatePicker(spec, id).element;
    const type = Form.inputs.includes(spec.type) ? spec.type : 'text';
    const limits = type === 'number' ? { min: spec.min ?? null, max: spec.max ?? null, step: spec.step || 'any', inputmode: 'decimal' } : { minlength: spec.minlength || null, maxlength: spec.max || null };
    return Dom.el('input', { ...common, ...limits, class: 'input', type, value: spec.value ?? null });
  }

  get controls() {
    return Array.from(this.form.elements).filter((control) => control.name && !control.disabled);
  }

  values() {
    const values = {};
    for (const control of this.controls) {
      if (control.type === 'checkbox') values[control.name] = control.checked;
      else if (control.type === 'number') values[control.name] = control.value === '' ? null : Number(control.value);
      else if (control.type === 'password') values[control.name] = control.value;
      else values[control.name] = control.value.trim();
    }
    return values;
  }

  fill(values) {
    for (const control of this.controls) {
      if (!(control.name in values)) continue;
      const value = values[control.name];
      if (control.type === 'checkbox') control.checked = Boolean(value);
      else control.value = value ?? '';
      control.dispatchEvent(new Event('change', { bubbles: true }));
    }
  }

  problem(control) {
    if (control.dataset.invalid) return control.dataset.invalid;
    if (control.type !== 'checkbox' && control.required && control.value.trim() === '') return 'Pflichtfeld.';
    const validity = control.validity;
    if (validity.valid) return null;
    if (validity.tooShort) return `Mindestens ${control.minLength} Zeichen.`;
    if (validity.tooLong) return 'Zu lang.';
    if (validity.rangeUnderflow) return `Mindestens ${Format.number(control.min, String(control.min).includes('.') ? 2 : 0)}.`;
    if (validity.rangeOverflow) return `Höchstens ${Format.number(control.max, String(control.max).includes('.') ? 2 : 0)}.`;
    if (validity.typeMismatch && control.type === 'email') return 'Bitte gültige E-Mail-Adresse.';
    for (const [key, message] of Object.entries(Form.messages)) if (validity[key]) return message;
    return 'Ungültiger Wert.';
  }

  validate() {
    const fields = {};
    for (const control of this.controls) {
      if (control.type === 'hidden' && !control.required && !control.dataset.invalid) continue;
      const message = this.problem(control);
      if (message && !fields[control.name]) fields[control.name] = message;
    }
    if (this.check) Object.assign(fields, this.check(this.values()) || {});
    return fields;
  }

  clear() {
    this.alert.hidden = true;
    this.alert.textContent = '';
    for (const error of this.form.querySelectorAll('.field__error')) {
      error.hidden = true;
      error.textContent = '';
    }
    for (const control of this.form.querySelectorAll('[aria-invalid]')) control.removeAttribute('aria-invalid');
  }

  errors(fields) {
    let first = null;
    const general = [];
    for (const [name, message] of Object.entries(fields)) {
      const control = this.form.querySelector(`[name="${CSS.escape(name)}"]`);
      const wrapper = control ? control.closest('.field') : null;
      const error = wrapper ? wrapper.querySelector('.field__error') : null;
      if (!error) {
        general.push(message);
        continue;
      }
      error.textContent = message;
      error.hidden = false;
      const visible = control.type === 'hidden' ? control.closest('.field').querySelector('button, input:not([type="hidden"])') : control;
      (visible || control).setAttribute('aria-invalid', 'true');
      first = first || visible || control;
    }
    if (general.length) this.message(general.join(' '));
    if (first && typeof first.focus === 'function') first.focus({ preventScroll: true });
  }

  message(text) {
    this.alert.textContent = text;
    this.alert.hidden = false;
  }

  get buttons() {
    return Array.from(document.querySelectorAll(`#${CSS.escape(this.form.id)} [type="submit"], [type="submit"][form="${CSS.escape(this.form.id)}"]`));
  }

  async send() {
    if (this.busy) return;
    this.clear();
    const fields = this.validate();
    if (Object.keys(fields).length) {
      this.errors(fields);
      return;
    }
    this.busy = true;
    for (const button of this.buttons) button.setAttribute('aria-busy', 'true');
    try {
      await this.submit(this.values(), this);
    } catch (error) {
      if (error instanceof ApiError && error.code === 'aborted') return;
      if (error instanceof ApiError && Object.keys(error.fields).length) this.errors(error.fields);
      else this.message(Api.message(error));
    } finally {
      this.busy = false;
      for (const button of this.buttons) button.removeAttribute('aria-busy');
    }
  }
}

class List extends Interface {
  static delay = 300;

  constructor(container, { load, render, empty = { title: 'Noch nichts vorhanden.', text: '' } }) {
    super();
    this.container = container;
    this.load = load;
    this.render = render;
    this.emptyState = empty;
    this.ticket = 0;
    this.items = [];
  }

  async reload() {
    const ticket = ++this.ticket;
    this.container.setAttribute('aria-busy', 'true');
    const timer = setTimeout(() => {
      if (ticket === this.ticket) this.show(this.skeleton());
    }, List.delay);
    try {
      const items = await this.load();
      if (ticket !== this.ticket) return this.items;
      this.items = Array.isArray(items) ? items : [];
      this.show(this.items.length ? this.render(this.items) : this.empty());
    } catch (error) {
      if (ticket !== this.ticket || (error instanceof ApiError && error.code === 'aborted')) return this.items;
      this.show(this.failure(error));
    } finally {
      clearTimeout(timer);
      if (ticket === this.ticket) this.container.removeAttribute('aria-busy');
    }
    return this.items;
  }

  show(node) {
    Dom.clear(this.container).append(node);
  }

  skeleton() {
    return Dom.el('div', { class: 'stack', 'aria-hidden': 'true' }, [1, 2, 3].map(() => Dom.el('div', { class: 'skeleton' })));
  }

  empty() {
    const { title, text, action = null, label = null } = this.emptyState;
    return Dom.el('div', { class: 'empty' }, [
      Dom.el('p', { class: 'empty__title', text: title }),
      text ? Dom.el('p', { text }) : null,
      action ? Dom.el('button', { class: 'btn btn--primary', type: 'button', dataset: { action }, text: label }) : null
    ]);
  }

  failure(error) {
    return UI.failure(error, () => this.reload());
  }
}

class Auth extends Interface {
  constructor(app, box) {
    super();
    this.app = app;
    this.box = box;
    this.account = null;
  }

  static target(path) {
    const valid = typeof path === 'string' && path.startsWith('/') && !path.startsWith('//') && !path.startsWith('/\\') && !path.startsWith('/login');
    return valid ? path : '/';
  }

  static entry() {
    const here = location.pathname + location.search;
    return here === '/' || here.startsWith('/login') ? '/login' : `/login?ziel=${encodeURIComponent(here)}`;
  }

  get commands() {
    return { 'auth.logout': () => this.logout() };
  }

  is(role) {
    return this.account !== null && this.account.role === role;
  }

  async load() {
    try {
      this.account = await this.app.api.get('/auth/me', { key: 'auth-me' });
    } catch (error) {
      this.account = null;
      if (!(error instanceof ApiError) || ![401, 404].includes(error.status)) this.app.ui.fail(error);
    }
    this.render();
  }

  async login(values) {
    this.account = await this.app.api.post('/auth/login', values, { key: 'auth-login' });
    this.render();
  }

  async logout() {
    await this.app.api.post('/auth/logout', {}, { key: 'auth-logout' });
    this.account = null;
    this.render();
    this.app.ui.toast.show('Abgemeldet.', 'success');
    await this.app.router.go('/login', { replace: true });
  }

  expired() {
    if (!this.account) return;
    this.account = null;
    this.render();
    this.app.ui.toast.show('Sitzung abgelaufen. Bitte neu anmelden.', 'warning');
    this.app.router.go(Auth.entry(), { replace: true });
  }

  render() {
    if (!this.box) return;
    const link = this.account ? Dom.el('a', { href: '/konto', dataset: { nav: '' }, text: 'Konto' }) : Dom.el('a', { href: '/login', dataset: { nav: '' }, text: 'Anmelden' });
    Dom.clear(this.box).append(link);
    this.app.router.mark();
  }
}

class Passkey extends Interface {
  static path = '/anmelden';
  static flag = 'passkey';
  static missing = [404, 501];
  static failed = 'Der Passkey konnte nicht verwendet werden.';
  static messages = {
    NotAllowedError: 'Die Anmeldung wurde abgebrochen.',
    InvalidStateError: 'Dieses Gerät hat schon einen Passkey für die Werft.',
    SecurityError: 'Die Adresse der Seite passt nicht zum Passkey.',
    NotSupportedError: 'Dieses Gerät kann keinen Passkey anlegen.'
  };

  constructor(app) {
    super();
    this.app = app;
    this.active = app.store.get(Passkey.flag, false) === true;
  }

  get available() {
    return window.isSecureContext && typeof window.PublicKeyCredential === 'function' && Boolean(navigator.credentials);
  }

  get commands() {
    return { 'anmeldung.abmelden': () => this.logout() };
  }

  static entry() {
    const here = location.pathname + location.search;
    return here === '/' || here.startsWith(Passkey.path) ? Passkey.path : `${Passkey.path}?ziel=${encodeURIComponent(here)}`;
  }

  static target(path) {
    const target = Auth.target(path);
    return target.startsWith(Passkey.path) ? '/' : target;
  }

  static clean(object) {
    return Object.fromEntries(Object.entries(object).filter(([, value]) => value !== null && value !== undefined));
  }

  static known(list) {
    return (list || []).map((item) => ({ ...item, id: Bytes.decode(item.id) }));
  }

  static request(options) {
    const key = options.publicKey;
    return Passkey.clean({ ...key, challenge: Bytes.decode(key.challenge), allowCredentials: Passkey.known(key.allowCredentials) });
  }

  static creation(options) {
    const key = options.publicKey;
    return Passkey.clean({ ...key, challenge: Bytes.decode(key.challenge), user: { ...key.user, id: Bytes.decode(key.user.id) }, excludeCredentials: Passkey.known(key.excludeCredentials) });
  }

  static credential(credential, response) {
    return { id: credential.id, rawId: Bytes.encode(credential.rawId), type: credential.type, extensions: credential.getClientExtensionResults(), response };
  }

  static assertion(credential) {
    const { authenticatorData, clientDataJSON, signature, userHandle } = credential.response;
    return Passkey.credential(credential, {
      authenticatorData: Bytes.encode(authenticatorData),
      clientDataJSON: Bytes.encode(clientDataJSON),
      signature: Bytes.encode(signature),
      userHandle: userHandle ? Bytes.encode(userHandle) : null
    });
  }

  static attestation(credential) {
    const { attestationObject, clientDataJSON } = credential.response;
    return Passkey.credential(credential, { attestationObject: Bytes.encode(attestationObject), clientDataJSON: Bytes.encode(clientDataJSON) });
  }

  remember(active) {
    if (this.active === active) return;
    this.active = active;
    if (active) this.app.store.set(Passkey.flag, true);
    else this.app.store.remove(Passkey.flag);
  }

  required() {
    this.remember(true);
    if (location.pathname.startsWith(Passkey.path)) return;
    this.app.push.reset();
    this.app.router.go(Passkey.entry(), { replace: true });
  }

  async ask(run) {
    try {
      const credential = await run();
      if (!credential) throw new ApiError(0, 'passkey', Passkey.failed);
      return credential;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      const reason = error && error.name ? error.name : 'Error';
      Passkey.log('abgebrochen', reason);
      throw new ApiError(0, 'passkey', Passkey.messages[reason] || Passkey.failed);
    }
  }

  async login() {
    const begin = await this.app.api.post('/anmeldung/start', {}, { key: 'passkey-start' });
    const credential = await this.ask(() => navigator.credentials.get({ publicKey: Passkey.request(begin.optionen) }));
    await this.app.api.post('/anmeldung/ende', { ticket: begin.ticket, credential: Passkey.assertion(credential) }, { key: 'passkey-ende' });
    this.remember(true);
    Passkey.log('angemeldet');
  }

  async register(code) {
    const begin = await this.app.api.post('/anmeldung/registrieren/start', { code, name: Device.label }, { key: 'passkey-registrieren-start' });
    const credential = await this.ask(() => navigator.credentials.create({ publicKey: Passkey.creation(begin.optionen) }));
    await this.app.api.post('/anmeldung/registrieren/ende', { ticket: begin.ticket, credential: Passkey.attestation(credential) }, { key: 'passkey-registrieren-ende' });
    this.remember(true);
    Passkey.log('registriert');
  }

  async logout() {
    try {
      await this.app.api.post('/anmeldung/abmelden', {}, { key: 'passkey-abmelden' });
    } catch (error) {
      if (!(error instanceof ApiError) || !Passkey.missing.includes(error.status)) throw error;
      this.remember(false);
      this.app.router.view.refresh();
      return;
    }
    this.app.push.reset();
    await this.app.router.go(Passkey.path, { replace: true });
    this.app.ui.toast.show('Abgemeldet.', 'success');
  }
}

class Eilmeldung extends Interface {
  static worker = '/sw.js';
  static failed = 'Die Eilmeldungen konnten nicht eingerichtet werden.';

  constructor(app) {
    super();
    this.app = app;
    this.key = null;
    this.state = null;
    this.checked = null;
    this.busy = false;
  }

  get supported() {
    return window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  }

  get commands() {
    return { 'eilmeldung.umschalten': (target) => this.toggle(target) };
  }

  reset() {
    this.key = null;
    this.state = null;
    this.checked = null;
  }

  ready() {
    if (!this.checked) this.checked = this.probe();
    return this.checked;
  }

  async probe() {
    if (!this.supported) return false;
    try {
      const { schluessel } = await this.app.api.post('/push/schluessel', {}, { key: 'push-schluessel' });
      if (typeof schluessel !== 'string' || schluessel === '') return false;
      this.key = schluessel;
      await navigator.serviceWorker.register(Eilmeldung.worker, { scope: '/' });
      const registration = await navigator.serviceWorker.ready;
      const subscription = await registration.pushManager.getSubscription();
      this.state = Boolean(subscription) && Notification.permission === 'granted';
      if (this.state) await this.send(subscription);
      Eilmeldung.log('bereit', this.state ? 'an' : 'aus');
      return true;
    } catch (error) {
      this.state = null;
      Eilmeldung.log('nicht angeboten', error instanceof ApiError ? `${error.status} ${error.code}` : String(error));
      return false;
    } finally {
      const view = this.app.router.view;
      if (view) view.refresh();
    }
  }

  send(subscription) {
    const { endpoint, keys } = subscription.toJSON();
    return this.app.api.post('/push/abonnieren', { endpoint, keys, name: Device.label }, { key: 'push-abonnieren' });
  }

  async toggle(target) {
    if (this.busy || this.state === null) return;
    this.busy = true;
    target.setAttribute('aria-busy', 'true');
    try {
      if (this.state) await this.off();
      else await this.on();
    } finally {
      this.busy = false;
      target.removeAttribute('aria-busy');
    }
  }

  async subscribe(registration) {
    const existing = await registration.pushManager.getSubscription();
    if (existing) return existing;
    try {
      return await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: Bytes.decode(this.key) });
    } catch (error) {
      Eilmeldung.log('abo gescheitert', error && error.name ? error.name : String(error));
      throw new ApiError(0, 'push', Eilmeldung.failed);
    }
  }

  async on() {
    const permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    if (permission !== 'granted') {
      this.app.ui.toast.show('Eilmeldungen sind im Browser nicht erlaubt. Bitte in den Einstellungen der Seite zulassen.', 'warning');
      return;
    }
    const registration = await navigator.serviceWorker.ready;
    await this.send(await this.subscribe(registration));
    this.change(true);
    this.app.ui.toast.show('Eilmeldungen sind an.', 'success');
  }

  async off() {
    const registration = await navigator.serviceWorker.ready;
    const subscription = await registration.pushManager.getSubscription();
    if (subscription) {
      await this.app.api.post('/push/abmelden', { endpoint: subscription.endpoint }, { key: 'push-abmelden' });
      await subscription.unsubscribe();
    }
    this.change(false);
    this.app.ui.toast.show('Eilmeldungen sind aus.', 'success');
  }

  change(state) {
    this.state = state;
    const view = this.app.router.view;
    if (view) view.refresh();
  }
}

class UI extends Interface {
  constructor(app) {
    super();
    this.app = app;
    this.modal = new Modal();
    this.toast = new Toast(document.querySelector('[data-role="toast-region"]'));
  }

  bind() {
    document.addEventListener('click', (e) => {
      const copy = Dom.closest(e, '[data-copy]');
      if (copy) {
        Clipboard.copy(copy.dataset.copy).then((done) => this.toast.show(done ? 'Kopiert.' : 'Kopieren nicht möglich.', done ? 'success' : 'warning'));
        return;
      }
      const target = Dom.closest(e);
      if (!target || target.closest('dialog') || target.closest('[data-role="toast-region"]')) return;
      Promise.resolve()
        .then(() => this.app.dispatch(target.dataset.action, target, e))
        .catch((error) => this.fail(error));
    });
  }

  fail(error) {
    if (error instanceof ApiError && error.code === 'aborted') return;
    UI.log('fail', error instanceof ApiError ? `${error.status} ${error.code}` : String(error));
    this.toast.show(Api.message(error), 'danger');
  }

  static failure(error, retry) {
    const button = Dom.el('button', { class: 'btn btn--secondary btn--sm', type: 'button', text: 'Erneut versuchen' });
    button.addEventListener('click', retry);
    return Dom.el('div', { class: 'alert alert--danger', role: 'alert' }, [Dom.el('div', { class: 'stack' }, [Dom.el('p', { text: Api.message(error) }), Dom.el('div', {}, [button])])]);
  }
}

class TowerView extends View {
  static marks = { verbunden: 'success', 'liegt drin': 'success', fehlt: 'danger', Fehler: 'danger', 'nicht erreichbar': 'warning', 'prüft': 'warning' };

  constructor(app, params) {
    super(app, params);
    this.data = null;
    this.busy = false;
    this.again = false;
    this.drawn = '';
    this.store = new Store('tower');
    this.selected = this.store.get('projekt');
    this.rail = Dom.el('nav', { class: 'rail', 'aria-label': 'Projekte' });
    this.box = Dom.el('div', { class: 'stack board' }, [Dom.el('p', { class: 'hint', text: 'Wird geladen …' })]);
    this.shell = Dom.el('div', { class: 'workspace' }, [this.rail, this.box]);
    this.box.addEventListener('pointerdown', (event) => this.hold(event), { passive: true });
    this.box.addEventListener('keydown', (event) => this.typed(event));
    this.box.addEventListener('focusout', (event) => this.left(event), { passive: true });
    this.box.addEventListener('input', (event) => this.note(event), { passive: true });
    this.drafts = new Map();
    this.talks = new Map();
    this.orders = new Map();
    this.budgets = new Map();
    this.waiting = new Map();
    this.rulesSent = new Map();
    this.current = null;
    this.rulesNode = null;
    this.shown = null;
    this.live = new Live('/api/live', () => this.load());
    this.onVisible = () => {
      if (document.visibilityState !== 'visible') {
        this.live.stop();
        return;
      }
      this.live.start();
      this.load();
    };
  }

  get title() {
    return 'Werft';
  }

  get commands() {
    return {
      'projekt.entfernen': (target) => this.remove(target),
      'projekt.waehlen': (target) => this.choose(target.dataset.projekt),
      'projekt.anlegen': (target) => this.open(target, null),
      'projekt.bearbeiten': (target) => this.open(target, this.data ? this.data.projekte.find((item) => item.kennung === target.dataset.projekt) : null),
      'tresor.oeffnen': (target) => this.vault(target),
      'kasse.teilen': (target) => this.share(target),
      'kasse.budget': (target) => this.spend(target),
      'kasse.verwerfen': (target) => this.unshare(target),
      'console.zeigen': () => this.total(),
      'kasse.gesamt': (target) => this.limit(target),
      'regeln.bearbeiten': (target) => this.edit(target.dataset.ziel),
      'regeln.neu': (target) => this.edit(`neu|${target.dataset.ziel}`),
      'regeln.zuruecksetzen': () => this.reset(),
      'regeln.speichern': (target) => this.saveRules(target),
      'regeln.ordnen': (target) => this.rulesRequest(target, 'ordnen', 'Sonnet sortiert die Regeln ein. Das dauert ein paar Minuten.'),
      'regeln.uebernehmen': (target) => this.rulesRequest(target, 'uebernehmen', 'Übernommen.'),
      'regeln.verwerfen': (target) => this.rulesRequest(target, 'verwerfen', 'Vorschlag verworfen.'),
      'regeln.helfen': (target) => this.consult(target),
      'regeln.einfuegen': (target) => this.insert(target),
      'moment.aufnehmen': (target) => this.retake(target),
      'auftrag.einschaetzen': (target) => this.assess(target),
      'auftrag.bauen': (target) => this.decide(target, 'bauen', target.dataset.regeln === 'ja'),
      'auftrag.verwerfen': (target) => this.decide(target, 'verwerfen', false),
      'auftrag.vorlage': (target) => this.prefill(target.dataset.text),
      'auftrag.abbrechen': (target) => this.cancelOrder(target),
      'roadmap.pflegen': (target) => this.wish(target, '/roadmap', 'roadmap', 'Sonnet schätzt die Roadmap neu ein.'),
      'chronik.einrichten': (target) => this.wish(target, '/chronik', 'chronik', 'Haiku schreibt den CHANGELOG aus der Git-Geschichte. Danach geht er über die Freigabe auf GitHub.')
    };
  }

  static HEAT = [30, 95];

  health(tower) {
    const m = tower && tower.messung;
    if (!m) return null;
    const heat = m.temp === null ? null : Math.round(Math.min(100, Math.max(0, (m.temp - TowerView.HEAT[0]) / (TowerView.HEAT[1] - TowerView.HEAT[0]) * 100)));
    const gauge = (label, percent, value, detail) => {
      const tone = percent === null ? 'leer' : percent >= 90 ? 'hoch' : percent >= 75 ? 'warm' : 'ok';
      return Dom.el('div', { class: `gauge gauge--${tone}`, role: 'meter', 'aria-label': `${label} ${value}`, 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(percent ?? 0) }, [
        Dom.el('span', { class: 'gauge__label', text: label }),
        Dom.el('span', { class: 'gauge__value', text: value }),
        this.bar(percent ?? 0),
        detail ? Dom.el('span', { class: 'gauge__detail', text: detail }) : null
      ]);
    };
    return Dom.el('div', { class: 'health', 'aria-label': 'Tower' }, [
      Dom.el('span', { class: 'health__title', text: `Tower · läuft ${m.laeuft}` }),
      tower.neustart ? Dom.el('span', { class: 'health__title', text: `Neustart geplant: ${tower.neustart}. Die Werft pausiert vorher und macht danach weiter.` }) : tower.neustart_noetig ? Dom.el('span', { class: 'health__title', text: 'Update eingespielt, Neustart steht aus.' }) : null,
      gauge('CPU', m.cpu, `${m.cpu} %`, `${m.kerne} Kerne`),
      gauge('RAM', m.ram, `${m.ram} %`, m.ram_text),
      gauge('Temp', heat, m.temp === null ? '–' : `${Math.round(m.temp)} °C`, ''),
      gauge('Daten', m.daten, `${m.daten} %`, m.daten_text),
      gauge('System', m.ssd, `${m.ssd} %`, m.ssd_text)
    ]);
  }

  language(project) {
    const lang = project.sprache;
    if (!lang) return null;
    return Dom.el('span', { class: `lang lang--${lang.kennung}` }, [Dom.el('span', { class: 'lang__logo', 'aria-hidden': 'true' }), Dom.el('span', { text: lang.titel })]);
  }

  removal(project) {
    const button = Dom.el('button', { class: 'setup__remove', type: 'button', dataset: { hold: 'projekt.entfernen', projekt: project.kennung, titel: project.titel } }, [
      Dom.el('span', { class: 'hold__fill' }),
      Dom.el('span', { class: 'hold__text', text: 'Halten: vom Tower entfernen' })
    ]);
    button.addEventListener('pointerdown', (event) => this.hold(event), { passive: true });
    return button;
  }

  async remove(target) {
    if (this.app.ui.modal.isOpen && !target.closest('dialog')) return;
    const title = target.dataset.titel;
    const typed = await this.app.ui.modal.prompt({ title: `${title} vom Tower entfernen?`, label: `Zur Bestätigung „${title}“ eintippen`, ok: 'Entfernen', validate: (value) => (value.trim() === title ? null : `Bitte genau „${title}“ eintippen.`) });
    if (typed === null) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/projekt/entfernen', { projekt: target.dataset.projekt, bestaetigung: typed.trim() }, { key: 'projekt-entfernen' });
      this.app.ui.toast.show(`${title} wird vom Tower geräumt. GitHub und crates.io bleiben.`, 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  async build() {
    document.addEventListener('visibilitychange', this.onVisible, { passive: true });
    if (document.visibilityState === 'visible') this.live.start();
    await this.load();
    if (this.data) this.app.push.ready();
    return this.shell;
  }

  refresh() {
    if (this.data) this.render();
  }

  access() {
    const { push, passkey } = this.app;
    return [
      push.state === null ? null : Dom.el('button', { class: 'rail__item', type: 'button', dataset: { action: 'eilmeldung.umschalten' }, 'aria-pressed': String(push.state), text: push.state ? 'Eilmeldungen: an' : 'Eilmeldungen: aus' }),
      passkey.active ? Dom.el('button', { class: 'rail__item', type: 'button', dataset: { action: 'anmeldung.abmelden' }, text: 'Abmelden' }) : null
    ];
  }

  leave() {
    document.removeEventListener('visibilitychange', this.onVisible);
    this.live.stop();
  }

  renew(version) {
    if (!version) return false;
    if (!this.version) this.version = version;
    if (version === this.version) return false;
    const typing = document.activeElement instanceof HTMLInputElement || document.activeElement instanceof HTMLTextAreaElement;
    if (typing || this.app.ui.modal.isOpen) return false;
    this.live.stop();
    window.location.reload();
    return true;
  }

  async load() {
    if (this.busy) {
      this.again = true;
      return;
    }
    this.busy = true;
    try {
      this.data = await this.app.api.get('/status', { key: 'status' });
      if (this.renew(this.data.fassung)) return;
      this.render();
    } catch (error) {
      if (this.data) this.app.ui.fail(error);
      else Dom.clear(this.box).append(UI.failure(error, () => this.load()));
    } finally {
      this.busy = false;
    }
    if (this.again) {
      this.again = false;
      await this.load();
    }
  }

  render() {
    const { projekte, tresor } = this.data;
    const project = projekte.find((item) => item.kennung === this.selected) || projekte[0] || null;
    const keys = project ? (tresor.projekte.find((item) => item.kennung === project.kennung) || { schluessel: [] }).schluessel : [];
    const gesamt = this.data.gesamt;
    const stamp = JSON.stringify([projekte.map((item) => [item.kennung, item.titel]), project, keys, tresor.allgemein, gesamt, this.app.push.state, this.app.passkey.active], (key, value) => (key === 'live' ? undefined : value));
    if (stamp === this.drawn && this.pulse(project)) return;
    const typing = document.activeElement;
    if ((typing instanceof HTMLInputElement || typing instanceof HTMLTextAreaElement) && this.shell.contains(typing)) {
      if (!typing.dataset.waiting) {
        typing.dataset.waiting = 'true';
        typing.addEventListener('blur', () => {
          delete typing.dataset.waiting;
          this.render();
        }, { once: true, passive: true });
      }
      return;
    }
    this.drawn = stamp;
    Dom.morph(this.rail, [
      Dom.el('button', { class: 'rail__total', type: 'button', dataset: { action: 'console.zeigen' }, 'aria-label': 'Kosten aus der Claude Console' }, [
        Dom.el('span', { class: 'rail__money' }, [Dom.el('strong', { class: `rail__rest rail__rest--${gesamt.rest <= 0 ? 'danger' : gesamt.rest < gesamt.budget * 0.1 ? 'warning' : 'success'}`, text: Format.number(gesamt.rest, 2) }),Dom.el('span', { class: 'setup__meta', text: ` / ${Format.number(gesamt.budget, 0)} $` })]),
        Dom.el('span', { class: 'rail__source' }, [
          this.dot(gesamt.console.ok ? 'verbunden' : 'Fehler'),
          gesamt.console.ok ? 'verbunden' : 'nicht verbunden'
        ])
      ]),
      Dom.el('button', { class: 'rail__add', type: 'button', dataset: { action: 'projekt.anlegen' }, 'aria-label': 'Neues Projekt', text: '+ Projekt' }),
      ...projekte.map((item) => {
        const active = project && item.kennung === project.kennung;
        return Dom.el('div', { class: 'rail__row' }, [
          Dom.el('button', { class: 'rail__item', type: 'button', dataset: { action: 'projekt.waehlen', projekt: item.kennung }, 'aria-current': active ? 'true' : null, text: item.titel }),
          ...(active ? [Dom.el('button', { class: 'rail__edit', type: 'button', dataset: { action: 'projekt.bearbeiten', projekt: item.kennung }, 'aria-label': `${item.titel} bearbeiten`, text: '✎' })] : [])
        ]);
      }),
      Dom.el('button', { class: 'rail__item rail__vault', type: 'button', dataset: { action: 'tresor.oeffnen' }, text: `Tresor${tresor.allgemein.every((item) => item.vorhanden && item.ok !== false) ? '' : ' !'}` }),
      ...this.access(),
      this.health(this.data.tower)
    ]);
    this.current = project;
    this.rulesNode = project ? this.ruleCard(project) : null;
    const reading = project && project.moment && project.moment.status === 'läuft' && project.moment.modus === 'voll' ? project.moment : null;
    const cards = project ? [this.setup(project, keys, tresor.allgemein), this.rulesNode, this.snapshot(project), this.order(project), reading ? this.intake(project, reading) : null] : [Dom.el('p', { class: 'hint', text: 'Noch kein Projekt. Links auf „+ Projekt“ tippen.' })];
    const shown = project ? project.kennung : '';
    if (this.shown === shown) Dom.morph(this.box, cards);
    else Dom.clear(this.box).append(...cards.filter(Boolean));
    this.shown = shown;
    this.rulesNode = project ? this.box.querySelector(':scope > .rules') : null;
    if (this.box.classList.contains('board--locked') !== Boolean(reading)) this.box.classList.toggle('board--locked', Boolean(reading));
    this.box.inert = Boolean(reading);
  }

  choose(kennung) {
    this.selected = kennung;
    this.store.set('projekt', kennung);
    if (this.data) this.render();
  }

  async open(target, project) {
    if (this.app.ui.modal.isOpen) return;
    const editing = Boolean(project);
    const stored = editing ? (this.data.tresor.projekte.find((item) => item.kennung === project.kennung) || { schluessel: [] }).schluessel : [];
    const values = await this.app.ui.modal.ask({
      title: editing ? `${project.titel} bearbeiten` : 'Neues Projekt',
      aside: editing ? [this.removal(project)] : [],
      ok: editing ? 'Speichern' : 'Anlegen',
      cancel: 'Abbrechen',
      cancelValue: null,
      build: (finish) => {
        const input = (name, placeholder, extra = {}) => Dom.el('input', { class: 'input input--sm', type: 'text', name, placeholder, autocomplete: 'off', spellcheck: 'false', ...extra });
        const secret = (name, placeholder) => input(name, editing ? `${placeholder}: neu eintragen, leer = behalten` : placeholder, { type: 'password', autocomplete: 'new-password', maxlength: 300 });
        const titel = input('titel', 'Name, z. B. Mein Projekt', { maxlength: 40, value: editing ? project.titel : null });
        const github = editing ? Dom.el('code', { class: 'setup__path', text: project.github }) : input('github', 'GitHub-Repo, z. B. konto/projekt', { maxlength: 140 });
        const repo = () => (editing ? project.github : github.value.trim());
        const budget = input('budget', 'Budget in $ im Monat, z. B. 50', { inputmode: 'decimal', maxlength: 6, value: editing ? String(project.budget) : null });
        const places = Dom.el('div', { class: 'create__places' });
        const crates = Dom.el('div', { class: 'create__crates' });
        const results = {};
        const testers = {
          'github-token': this.tester('github-token', editing ? 'GitHub-Token' : 'GitHub-Token (Contents: Read and write)', { repo, project: editing ? project.kennung : '', stored: editing ? stored : null, results, onResult: (data) => this.packages(crates, data), onInput: () => Dom.clear(crates) }),
          'crates-token': this.tester('crates-token', editing ? 'crates.io-Token' : 'crates.io-Token (beginnt mit cio)', { repo, project: editing ? project.kennung : '', stored: editing ? stored : null, results })
        };
        const keys = Object.fromEntries(Object.entries(testers).map(([art, item]) => [art, item.field]));
        const error = Dom.el('p', { class: 'field__error', hidden: true });
        const show = () => {
          const slug = editing ? project.kennung : TowerView.slug(repo() || titel.value);
          const next = slug ? `/srv/pruef/projekte/${slug}|/srv/freigabe/arbeit/${slug}` : '';
          if (places.dataset.shown === next) return;
          places.dataset.shown = next;
          Dom.clear(places).append(...(slug ? [['prüfen', `/srv/pruef/projekte/${slug}`], ['veröffentlichen', `/srv/freigabe/arbeit/${slug}`]].map(([label, path]) => Dom.el('span', { class: 'setup__pair' }, [Dom.el('span', { class: 'setup__meta', text: label }), Dom.el('code', { class: 'setup__path', text: path })])) : [Dom.el('span', { class: 'setup__meta', text: 'Ordner auf dem Tower erscheinen beim Tippen' })]));
        };
        titel.addEventListener('input', show);
        if (!editing) {
          github.addEventListener('input', () => {
            show();
            delete results['github-token'];
            Dom.clear(crates);
          });
        }
        show();
        const general = this.data.tresor.allgemein.find((item) => item.art === 'github-token');
        const generalReady = Boolean(general && general.vorhanden && general.ok !== false);
        let mode = editing ? 'repo' : 'neu';
        let way = 'rust';
        const chips = (label, options, current, onPick) => {
          const group = Dom.el('span', { class: 'setup__segment setup__segment--wide', role: 'radiogroup', 'aria-label': label });
          const draw = (value) => group.querySelectorAll('button').forEach((button) => {
            const on = button.dataset.value === value ? 'true' : 'false';
            button.setAttribute('aria-checked', on);
            button.setAttribute('aria-pressed', on);
          });
          group.append(...options.map(([value, text]) => {
            const button = Dom.el('button', { class: 'setup__chip', type: 'button', role: 'radio', dataset: { value }, text });
            button.addEventListener('click', () => {
              draw(value);
              onPick(value);
            });
            return button;
          }));
          draw(current);
          return group;
        };
        const idee = Dom.el('textarea', { class: 'input order__input', name: 'idee', rows: 4, maxlength: 2000, placeholder: 'Die Idee in eigenen Worten: Was soll das Projekt können, für wen?' });
        const money = () => {
          const value = Number(budget.value.trim().replace(',', '.'));
          const room = this.data.gesamt.frei + (editing ? project.budget : 0);
          return { value, message: value >= 1 && value <= room ? null : `Im Gesamtbudget sind ${Format.number(room, 2)} $ frei.` };
        };
        const fail = (message) => {
          error.textContent = message;
          error.hidden = false;
        };
        const submit = () => {
          if (mode === 'neu') {
            const values = { neu: true, titel: titel.value.trim(), weg: way, idee: idee.value.trim(), budget: money().value };
            const message = !generalReady ? 'Erst im Tresor den GitHub-Token für alle Projekte hinterlegen.'
              : !/^[A-Za-z0-9ÄÖÜäöüß][A-Za-z0-9ÄÖÜäöüß ._-]{1,39}$/.test(values.titel) ? 'Der Name hat 2 bis 40 Zeichen: Buchstaben, Ziffern, Leerzeichen, Punkt, Binde- und Unterstrich.'
                : values.idee.length < 10 ? 'Die Idee braucht mindestens 10 Zeichen.' : money().message;
            if (message) return fail(message);
            return finish(values);
          }
          const values = { titel: titel.value.trim(), github: repo(), budget: money().value };
          const typed = keys['github-token'].value.trim();
          const message = values.titel.length < 2 ? 'Der Name braucht mindestens 2 Zeichen.'
            : !/^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/.test(values.github) ? 'Das Repo sieht aus wie BESITZER/NAME.'
              : typed && results['github-token'] !== true ? 'Erst den GitHub-Token testen, er muss verbunden sein.'
                : !typed && !editing && !generalReady ? 'Einen GitHub-Token eintragen und testen oder im Tresor einen für alle Projekte hinterlegen.'
                  : keys['crates-token'].value.trim() && results['crates-token'] === false ? 'Der crates.io-Token ist fehlerhaft. Korrigieren oder leeren.'
                    : money().message;
          if (message) return fail(message);
          return finish({ ...values, schluessel: Object.fromEntries(Object.entries(keys).map(([art, field]) => [art, field.value.trim()])) });
        };
        const section = (label, children) => Dom.el('div', { class: 'create__section' }, [Dom.el('span', { class: 'create__label', text: label }), ...children]);
        const fresh = [
          section('Weg', [chips('Weg', Object.entries(TowerView.WAYS), way, (value) => { way = value; })]),
          section('Idee', [idee, Dom.el('span', { class: 'setup__meta', text: generalReady ? 'Die Werft legt ein öffentliches GitHub-Repo an, baut das Grundgerüst aus dem Startpaket, danach das MVP, und zeigt es als Vorschau.' : 'Erst im Tresor den GitHub-Token für alle Projekte hinterlegen.' })])
        ];
        const linked = [
          section('GitHub', [testers['github-token'].node, crates, Dom.el('span', { class: 'setup__meta', text: generalReady ? 'Leer lassen: dann gilt der GitHub-Token aus dem Tresor.' : '' })]),
          section('crates.io', [testers['crates-token'].node])
        ];
        const switchTo = (value) => {
          mode = value;
          error.hidden = true;
          for (const node of fresh) node.hidden = value !== 'neu';
          for (const node of [...linked, github, places]) node.hidden = value === 'neu';
        };
        switchTo(mode);
        return {
          body: [Dom.el('div', { class: 'create' }, [
            editing ? null : chips('Art', [['neu', 'Neu bauen'], ['repo', 'Vorhandenes Repo']], mode, switchTo),
            section('Projekt', [titel, github, places]),
            ...fresh,
            ...linked,
            section('Budget', [budget, Dom.el('span', { class: 'setup__meta', text: 'Claude-Schlüssel gelten für alle Projekte, sie liegen im Tresor.' })]),
            error
          ])],
          focus: titel,
          onOk: submit
        };
      }
    });
    if (!values) return;
    target.setAttribute('aria-busy', 'true');
    try {
      if (editing) {
        await this.app.api.post('/projekt/aendern', { ...values, projekt: project.kennung }, { key: 'projekt-aendern' });
        this.app.ui.toast.show(`${values.titel} ist gespeichert.`, 'success');
        return;
      }
      const data = await this.app.api.post('/projekt', values, { key: 'projekt-anlegen' });
      this.choose(data.kennung);
      this.app.ui.toast.show(values.neu ? `${values.titel} wird gegründet: Repo, Grundgerüst, dann das MVP.` : `${values.titel} ist angelegt. Der Tower holt es jetzt von GitHub.`, 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  tester(art, placeholder, { repo = () => '', project = '', stored = null, results, onResult = null, onInput = null }) {
    const field = Dom.el('input', { class: 'input input--sm', type: 'password', name: art, placeholder: stored ? `${placeholder}: neu eintragen, leer = behalten` : placeholder, autocomplete: 'new-password', spellcheck: 'false', maxlength: 300 });
    const status = Dom.el('span', { class: 'create__status' });
    const button = Dom.el('button', { class: 'btn btn--secondary btn--sm', type: 'button', text: 'Testen' });
    const saved = () => (stored ? [this.badge(this.key(stored, art).state), Dom.el('span', { class: 'setup__meta', text: 'gespeicherter Stand' })] : []);
    status.append(...saved());
    field.addEventListener('input', () => {
      delete results[art];
      Dom.clear(status).append(...(field.value ? [] : saved()));
      if (onInput) onInput();
    });
    button.addEventListener('click', async () => {
      if (button.hasAttribute('aria-busy')) return;
      const wert = field.value.trim();
      if (!wert && !(stored && this.key(stored, art).state !== 'fehlt')) {
        Dom.clear(status).append(this.badge('Fehler'), Dom.el('span', { class: 'setup__meta', text: 'Erst einen Schlüssel eintragen.' }));
        return;
      }
      button.setAttribute('aria-busy', 'true');
      Dom.clear(status).append(this.badge('prüft'));
      try {
        const data = await this.app.api.post('/projekt/pruefen', { art, github: repo(), projekt: project, wert }, { key: `pruefen-${art}` });
        if (wert) results[art] = data.ok;
        Dom.clear(status).append(this.badge(data.ok ? 'verbunden' : data.ok === null ? 'liegt drin' : 'Fehler'), Dom.el('span', { class: 'setup__meta', text: data.text }));
        if (onResult) onResult(data);
      } catch (failure) {
        Dom.clear(status).append(this.badge('Fehler'), Dom.el('span', { class: 'setup__meta', text: failure.message }));
      } finally {
        button.removeAttribute('aria-busy');
      }
    });
    return { field, node: Dom.el('div', { class: 'create__key' }, [Dom.el('div', { class: 'create__pair' }, [field, button]), status]) };
  }

  packages(box, data) {
    if (!data.pakete) return;
    Dom.clear(box).append(...(data.pakete.length ? data.pakete.map((item) => Dom.el('span', { class: 'setup__pair' }, [Dom.el('span', { text: item.name }), Dom.el('span', { class: 'setup__meta', text: item.version ? `crates.io ${item.version}` : 'noch nicht auf crates.io' })])) : [Dom.el('span', { class: 'setup__meta', text: 'keine Pakete gefunden' })]));
  }

  async vault(target) {
    if (this.app.ui.modal.isOpen || !this.data) return;
    const stored = this.data.tresor.allgemein;
    const values = await this.app.ui.modal.ask({
      title: 'Tresor für alle Projekte',
      ok: 'Speichern',
      cancel: 'Abbrechen',
      cancelValue: null,
      build: (finish) => {
        const results = {};
        const testers = {
          'anthropic-key': this.tester('anthropic-key', 'Claude-API-Schlüssel', { stored, results }),
          'admin-key': this.tester('admin-key', 'Admin-Schlüssel (Console, Kosten lesen)', { stored, results }),
          'github-token': this.tester('github-token', 'GitHub-Token (Repos anlegen, Contents und Pull requests schreiben)', { stored, results }),
          'crates-token': this.tester('crates-token', 'crates.io-Token (beginnt mit cio)', { stored, results })
        };
        const error = Dom.el('p', { class: 'field__error', hidden: true });
        const submit = () => {
          const filled = Object.entries(testers).filter(([, item]) => item.field.value.trim());
          const message = !filled.length ? 'Nichts eingetragen.' : filled.some(([art]) => !(art in results) || results[art] === false) ? 'Jeden neuen Schlüssel erst testen, er muss verbunden sein.' : null;
          if (message) {
            error.textContent = message;
            error.hidden = false;
            return;
          }
          finish(Object.fromEntries(filled.map(([art, item]) => [art, item.field.value.trim()])));
        };
        const section = (label, node) => Dom.el('div', { class: 'create__section' }, [Dom.el('span', { class: 'create__label', text: label }), node]);
        return {
          body: [Dom.el('div', { class: 'create' }, [section('Claude API', testers['anthropic-key'].node), section('Claude Console', testers['admin-key'].node), section('GitHub', testers['github-token'].node), section('crates.io', testers['crates-token'].node), Dom.el('span', { class: 'setup__meta', text: 'Gilt für alle Projekte, ein eigener Schlüssel im Projekt geht vor. Werte werden nie wieder angezeigt.' }), error])],
          focus: testers['anthropic-key'].field,
          onOk: submit
        };
      }
    });
    if (!values) return;
    target.setAttribute('aria-busy', 'true');
    try {
      for (const [art, wert] of Object.entries(values)) await this.app.api.post('/tresor', { projekt: '', art, wert }, { key: `tresor-${art}` });
      this.app.ui.toast.show('Im Tresor. Der Tower prüft die Schlüssel gleich noch einmal.', 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  static WAYS = { rust: 'Rust', 'rust-wasm': 'Rust + WebAssembly', python: 'Python', javascript: 'Vanilla JS' };

  static SPLIT = { tag: 'gleichmäßig auf jeden Tag verteilt', woche: 'auf jede Woche verteilt', monat: 'frei, auch an einem Tag' };

  static SPLIT_DONE = { tag: 'täglich verteilt', woche: 'wöchentlich verteilt', monat: 'frei im Monat' };

  static amount(text) {
    return Number(String(text).trim().replace(',', '.'));
  }

  static budgetChanged(project, draft) {
    return TowerView.amount(draft.budget) !== project.kasse.budget || draft.teilung !== project.kasse.teilung;
  }

  budgetDraft(project) {
    return this.budgets.get(project.kennung) || { budget: String(project.kasse.budget), teilung: project.kasse.teilung };
  }

  owner(target) {
    return this.data ? this.data.projekte.find((item) => item.kennung === target.dataset.projekt) : null;
  }

  share(target) {
    const project = this.owner(target);
    if (!project) return;
    this.budgets.set(project.kennung, { ...this.budgetDraft(project), teilung: target.dataset.teilung });
    this.redraw();
  }

  unshare(target) {
    this.budgets.delete(target.dataset.projekt);
    this.redraw();
  }

  typedBudget(field) {
    const project = this.owner(field);
    if (!project) return;
    const draft = { ...this.budgetDraft(project), budget: field.value };
    this.budgets.set(project.kennung, draft);
    const bar = this.box.querySelector(`[data-budget-bar="${project.kennung}"]`);
    const hidden = !TowerView.budgetChanged(project, draft);
    if (bar && bar.hidden !== hidden) bar.hidden = hidden;
  }

  async spend(target) {
    const project = this.owner(target);
    if (!project || target.hasAttribute('aria-busy')) return;
    const draft = this.budgetDraft(project);
    const amount = TowerView.amount(draft.budget);
    const room = this.data.gesamt.frei + project.budget;
    if (!(amount >= 1 && amount <= room)) {
      this.app.ui.toast.show(`Bitte 1 bis ${Format.number(room, 2)} $ eintragen. So viel ist im Gesamtbudget frei.`, 'warning');
      return;
    }
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/budget', { konto: project.kennung, budget: amount, teilung: draft.teilung }, { key: 'budget' });
      this.budgets.delete(project.kennung);
      this.app.ui.toast.show(`Gespeichert: ${Format.number(amount, 2)} $ im Monat, ${TowerView.SPLIT_DONE[draft.teilung]}.`, 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  static slug(text) {
    return String(text).split('/').pop().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
  }

  badge(text) {
    return Dom.el('span', { class: `badge badge--${TowerView.marks[text] || 'neutral'}`, text });
  }

  link(url, text) {
    return Dom.el('a', { class: 'setup__link', href: url, target: '_blank', rel: 'noopener noreferrer', text });
  }

  key(keys, art) {
    const found = keys.find((item) => item.art === art);
    if (!found || !found.vorhanden) return { state: 'fehlt' };
    if (found.ok === false) return { state: 'Fehler' };
    return { state: found.ok ? 'verbunden' : 'liegt drin' };
  }

  row(label, state, content) {
    return Dom.el('div', { class: 'setup__row' }, [
      Dom.el('span', { class: 'setup__label', text: label }),
      Dom.el('div', { class: 'setup__value' }, content),
      state ? this.dot(state) : Dom.el('span')
    ]);
  }

  path(value) {
    return Dom.el('code', { class: 'setup__path', 'data-selectable': true, text: value });
  }

  pie(mine, gesamt) {
    const whole = gesamt.budget || 1;
    const own = Math.min(100, (mine / whole) * 100);
    const others = Math.min(100 - own, (Math.max(0, gesamt.reserviert - mine) / whole) * 100);
    const ring = (part, offset, kind) => Dom.svg('circle', { class: `pie__${kind}`, cx: 18, cy: 18, r: 15.9155, 'stroke-dasharray': `${part} ${100 - part}`, 'stroke-dashoffset': offset });
    return Dom.svg('svg', { class: 'pie', viewBox: '0 0 36 36', 'aria-hidden': 'true' }, [
      ring(100, 0, 'free'),
      others > 0 ? ring(others, 25 - own, 'others') : null,
      own > 0 ? ring(own, 25, 'own') : null
    ]);
  }

  static countdown(stamp) {
    const minutes = Math.max(0, Math.round((new Date(stamp) - Date.now()) / 60000));
    const days = Math.floor(minutes / 1440);
    const hours = Math.floor((minutes % 1440) / 60);
    if (days) return `in ${days} ${days === 1 ? 'Tag' : 'Tagen'}${hours ? `, ${hours} Std.` : ''}`;
    return hours ? `in ${hours} Std.` : `in ${minutes % 60} Min.`;
  }

  resetCard(gesamt) {
    const money = (value) => `${Format.number(value, 2)} $`;
    const start = { budget: String(gesamt.budget), date: gesamt.ende.slice(0, 10), time: gesamt.abrechnung.uhrzeit };
    const amount = Dom.el('input', { class: 'input cost__field', type: 'text', inputmode: 'decimal', maxlength: 7, placeholder: 'Monatsbudget in $', autocomplete: 'off', value: start.budget, dataset: { field: 'gesamt' } });
    const picker = new DatePicker({ label: 'Nächster Reset', name: 'reset-datum', value: start.date, placeholder: 'Nächster Reset · TT.MM.JJJJ' }, 'reset-datum');
    const time = Dom.el('input', { class: 'input cost__time', type: 'text', inputmode: 'numeric', maxlength: 5, placeholder: 'HH:MM', autocomplete: 'off', value: start.time, dataset: { field: 'reset-zeit' } });
    const save = Dom.el('div', { class: 'cost__save', hidden: true }, [
      Dom.el('button', { class: 'setup__chip', type: 'button', text: 'Verwerfen' }),
      this.trigger('kasse.gesamt', 'Speichern')
    ]);
    save.lastChild.classList.add('setup__chip--primary');
    const card = Dom.el('div', { class: 'cost__setup' }, [
      Dom.el('div', { class: 'cost__stat' }, [
        Dom.el('div', { class: 'cost__input' }, [amount, Dom.el('span', { class: 'cost__unit', text: '$ im Monat' })]),
        Dom.el('span', { class: 'setup__meta', text: `für alle Projekte · reserviert ${money(gesamt.reserviert)} · frei ${money(gesamt.frei)}` })
      ]),
      Dom.el('div', { class: 'cost__stat' }, [
        Dom.el('div', { class: 'cost__input' }, [picker.element, time]),
        Dom.el('span', { class: 'setup__meta', text: `Reset ${TowerView.countdown(gesamt.ende)} · danach jeden Monat am ${gesamt.abrechnung.tag}. um ${gesamt.abrechnung.uhrzeit}` })
      ]),
      save
    ]);
    const changed = () => {
      const dirty = amount.value.trim() !== start.budget || picker.input.value !== start.date || time.value.trim() !== start.time;
      if (save.hidden === dirty) save.hidden = !dirty;
    };
    card.addEventListener('input', changed, { passive: true });
    card.addEventListener('click', () => queueMicrotask(changed), { passive: true });
    save.firstChild.addEventListener('click', () => {
      amount.value = start.budget;
      picker.input.value = start.date;
      picker.show();
      time.value = start.time;
      save.hidden = true;
    });
    return card;
  }

  async limit(target) {
    if (!this.data) return;
    const form = target.closest('.cost__setup');
    const amount = Number(form.querySelector('[data-field="gesamt"]').value.trim().replace(',', '.'));
    const date = DatePicker.parse(form.querySelector('input[name="reset-datum"]').value);
    const day = date ? date.getDate() : 0;
    const time = form.querySelector('[data-field="reset-zeit"]').value.trim();
    const problem = !(amount >= 1 && amount <= 10000) ? 'Das Budget liegt zwischen 1 und 10 000 $.'
      : amount < this.data.projekte.length ? 'Jedes Projekt braucht mindestens 1 $.'
      : !date ? 'Wähle das Datum des nächsten Resets.'
      : day > 28 ? 'Der Reset muss an einem Tag 1 bis 28 liegen, damit es ihn in jedem Monat gibt.'
      : !/^([01]\d|2[0-3]):[0-5]\d$/.test(time) ? 'Die Uhrzeit hat die Form HH:MM, zum Beispiel 10:19.' : null;
    if (problem) {
      this.app.ui.toast.show(problem, 'warning');
      return;
    }
    target.setAttribute('aria-busy', 'true');
    try {
      const data = await this.app.api.post('/budget', { konto: 'gesamt', budget: amount, tag: day, uhrzeit: time }, { key: 'budget-gesamt' });
      this.app.ui.modal.close();
      this.app.ui.toast.show(data.gekuerzt ? 'Gespeichert. Alle Projekte wurden anteilig gekürzt.' : `Gespeichert. Reset jeden Monat am ${day}. um ${time}, gilt für alle Projekte.`, 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  trigger(command, text) {
    const button = Dom.el('button', { class: 'setup__chip', type: 'button', text });
    button.addEventListener('click', () => Promise.resolve(this.commands[command](button)).catch((error) => this.app.ui.fail(error)));
    return button;
  }

  total() {
    if (this.app.ui.modal.isOpen || !this.data) return;
    const console = this.data.tresor.console;
    const gesamt = this.data.gesamt;
    const money = (value) => `${Format.number(value || 0, 2)} $`;
    const bar = (part, whole) => Dom.svg('svg', { class: 'cost__bar', viewBox: '0 0 100 4', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, [
      Dom.svg('rect', { class: 'cost__track', width: 100, height: 4, rx: 2 }),
      Dom.svg('rect', { class: 'cost__fill', width: Math.max(part > 0 ? 2 : 0, Math.min(100, whole ? (part / whole) * 100 : 0)), height: 4, rx: 2 })
    ]);
    const stat = (label, value) => Dom.el('div', { class: 'cost__stat' }, [Dom.el('span', { class: 'setup__meta', text: label }), Dom.el('strong', { text: value })]);
    const section = (title, items) => {
      const top = Math.max(...items.map((item) => item.kosten), 0.01);
      return Dom.el('div', { class: 'cost__section' }, [
        Dom.el('span', { class: 'cost__title', text: title }),
        ...items.map((item) => Dom.el('div', { class: 'cost__row' }, [
          Dom.el('span', { class: 'cost__name' }, [Dom.el('span', { text: item.label }), Dom.el('span', { class: 'setup__meta', text: item.meta })]),
          bar(item.kosten, top),
          Dom.el('strong', { class: 'cost__amount', text: money(item.kosten) })
        ]))
      ]);
    };
    const tower = console.tower || { name: 'Tower', kosten: gesamt.verbraucht, heute: 0, anfragen: 0 };
    const setup = this.resetCard(gesamt);
    const body = console.fehler ? [setup, Dom.el('p', { class: 'field__error', text: `Console nicht erreichbar: ${console.fehler}` })] : [
      setup,
      Dom.el('div', { class: 'cost__hero' }, [
        Dom.el('span', { class: 'setup__meta', text: `${TowerView.until(gesamt.beginn)} bis ${TowerView.until(gesamt.ende)} · Arbeitsbereich ${tower.name} · ${tower.anfragen} Anfragen` }),
        Dom.el('strong', { class: `cost__big rail__rest--${gesamt.rest <= 0 ? 'danger' : 'warning'}`, text: money(gesamt.verbraucht) }),
        Dom.el('span', { class: 'setup__meta', text: `Console ${money(tower.kosten)} bis ${gesamt.console.bis} · Tower zählt live ${money(this.data.gesamt.verbraucht)} · es gilt die höhere` }),
        bar(gesamt.verbraucht, gesamt.budget),
        Dom.el('span', { class: 'setup__meta', text: `${money(gesamt.rest)} übrig von ${money(gesamt.budget)} bis ${TowerView.until(gesamt.ende)}` })
      ]),
      Dom.el('div', { class: 'cost__stats' }, [stat('Heute laut Console', money(tower.heute)), stat('Reserviert', money(gesamt.reserviert)), stat('Frei für Projekte', money(gesamt.frei))]),
      section('Arbeitsbereiche', (console.bereiche || []).map((item) => ({ label: item.name, meta: item.tower ? 'Tower' : `${item.anfragen} Anfragen`, kosten: item.kosten }))),
      section('Modelle · ganze Organisation', console.modelle.filter((item) => item.anfragen).map((item) => ({ label: item.name.replace('claude-', ''), meta: `${item.anfragen} Anfragen`, kosten: item.kosten }))),
      section('Schlüssel', console.schluessel.map((item) => ({ label: item.gehoert || item.name, meta: item.gehoert ? item.name : '', kosten: item.kosten }))),
      gesamt.kostenbuch && gesamt.kostenbuch.buchungen ? section(`Kostenbuch seit Beginn · ${money(gesamt.kostenbuch.gesamt)}`, Object.entries(gesamt.kostenbuch.projekte).map(([name, kosten]) => ({ label: name, meta: 'Projekt', kosten })).concat(Object.entries(gesamt.kostenbuch.modelle).map(([name, kosten]) => ({ label: TowerView.MODEL_NAMES[name] || name, meta: 'Modell', kosten })))) : null,
      Dom.el('p', { class: 'cost__foot', text: `Organisation gesamt ${money(console.gesamt)} · Vormonat ${money(console.vormonat)}` }),
      Dom.el('p', { class: 'cost__foot', text: `zuletzt abgefragt ${console.zeit.slice(-5)}, alle 5 Minuten` })
    ];
    this.app.ui.modal.open({ title: 'Claude Console', size: 'sm', body: [Dom.el('div', { class: 'cost' }, body)], actions: [Dom.el('button', { class: 'btn btn--secondary btn--sm', type: 'button', dataset: { action: 'modal.close' }, text: 'Schließen' })] });
  }

  budget(project) {
    const kasse = project.kasse;
    const money = (value) => `${Format.number(value, 2)} $`;
    const draft = this.budgetDraft(project);
    const field = Dom.el('input', { class: 'input setup__amount', type: 'text', inputmode: 'decimal', maxlength: 6, placeholder: '$', autocomplete: 'off', value: draft.budget, dataset: { field: 'budget', projekt: project.kennung } });
    const changed = TowerView.budgetChanged(project, draft);
    const bar = Dom.el('span', { class: 'setup__save', hidden: !changed, dataset: { budgetBar: project.kennung } }, [
      Dom.el('button', { class: 'setup__chip', type: 'button', dataset: { action: 'kasse.verwerfen', projekt: project.kennung }, text: 'Verwerfen' }),
      Dom.el('button', { class: 'setup__chip setup__chip--primary', type: 'button', dataset: { action: 'kasse.budget', projekt: project.kennung }, text: 'Speichern' })
    ]);
    const before = Math.max(0, kasse.budget - (kasse.monat - kasse.heute));
    const weekBefore = Math.max(0, kasse.budget - (kasse.monat - kasse.woche));
    const plan = {
      tag: [`heute höchstens ${money(kasse.tagesgeld)}, verbraucht ${money(kasse.heute)}`, `${money(before)} ÷ ${kasse.resttage} Resttage`],
      woche: [`diese Woche höchstens ${money(kasse.wochengeld)}, verbraucht ${money(kasse.woche)}`, `${money(weekBefore)} Rest × ${kasse.wochentage} von ${kasse.wochenrest} Tagen, egal an welchem Tag`],
      monat: ['kein Tageslimit', 'darf alles auch an einem Tag verbrauchen']
    }[kasse.teilung];
    const end = TowerView.until(kasse.ende);
    const gesamt = this.data.gesamt;
    const reached = { tag: kasse.heute >= kasse.tagesgeld, woche: kasse.woche >= kasse.wochengeld, monat: kasse.monat >= kasse.budget }[kasse.teilung];
    return this.section('Budget', `${TowerView.until(kasse.beginn)} bis ${end} · noch ${kasse.resttage} ${kasse.resttage === 1 ? 'Tag' : 'Tage'}`, [
      Dom.el('div', { class: 'spend' }, [
        Dom.el('div', { class: 'spend__top' }, [
          Dom.el('strong', { class: 'spend__big', text: money(kasse.monat) }),
          Dom.el('span', { class: 'setup__meta', text: `von ${money(kasse.budget)} verbraucht` }),
          Dom.el('strong', { class: 'spend__rest', text: `${money(kasse.rest)} übrig` })
        ]),
        this.bar(kasse.budget ? (kasse.monat / kasse.budget) * 100 : 0),
        Dom.el('span', { class: `spend__limit${reached ? ' spend__limit--reached' : ''}`, text: reached ? `${plan[0]} · erreicht, Pause bis ${kasse.teilung === 'woche' ? 'Montag' : kasse.teilung === 'tag' ? 'morgen' : 'nächsten Monat'}` : `${plan[0]} · ${plan[1]}` })
      ]),
      this.forecast(project.hochrechnung, project.auftrag, kasse),
      this.models(gesamt.modelle),
      this.ledger(project.kostenbuch),
      Dom.el('div', { class: 'setup__budget' }, [
        this.pie(kasse.budget, gesamt),
        Dom.el('div', { class: 'setup__plan' }, [
          Dom.el('span', { class: 'setup__line' }, [Dom.el('span', { class: 'setup__meta', text: 'Monatsbudget' }), field, Dom.el('span', { class: 'setup__meta', text: '$' }), bar]),
          Dom.el('span', { class: 'setup__meta', text: `${Format.number(gesamt.budget ? (kasse.budget / gesamt.budget) * 100 : 0, 0)} % vom Gesamtbudget ${Format.number(gesamt.budget, 0)} $ · frei ${money(gesamt.frei)}` })
        ]),
        Dom.el('span', { class: 'setup__split' }, [
          Dom.el('span', { class: 'setup__segment', role: 'radiogroup', 'aria-label': 'Verteilen' }, [['tag', 'Tag'], ['woche', 'Woche'], ['monat', 'Monat']].map(([teilung, text]) => Dom.el('button', { class: 'setup__chip', type: 'button', role: 'radio', dataset: { action: 'kasse.teilen', projekt: project.kennung, teilung }, 'aria-checked': draft.teilung === teilung ? 'true' : 'false', 'aria-pressed': draft.teilung === teilung ? 'true' : 'false', text }))),
          Dom.el('span', { class: 'setup__meta', text: TowerView.SPLIT[draft.teilung] })
        ])
      ])
    ]);
  }

  static about(value) {
    return `≈ ${Format.number(value, value < 10 ? 2 : 0)} $`;
  }

  static until(stamp) {
    const date = new Date(stamp);
    const day = new Intl.DateTimeFormat('de-DE', { day: 'numeric', month: 'short' }).format(date);
    const time = new Intl.DateTimeFormat('de-DE', { hour: '2-digit', minute: '2-digit' }).format(date);
    return time === '00:00' ? day : `${day}, ${time}`;
  }

  static MODEL_NAMES = { haiku: 'Haiku', sonnet: 'Sonnet', opus: 'Opus', fable: 'Fable', unbekannt: 'vor dem Kostenbuch' };

  ledger(book) {
    if (!book || !book.buchungen) return null;
    const money = (value) => `${Format.number(value, 2)} $`;
    const since = new Intl.DateTimeFormat('de-DE', { day: 'numeric', month: 'short', year: 'numeric' }).format(new Date(book.seit * 1000));
    const label = (item) => (item.abschnitt ? `Abschnitt ${item.abschnitt} „${item.titel}“` : item.titel);
    return Dom.el('div', { class: 'forecast' }, [
      Dom.el('span', { class: 'cost__title', text: `Kostenbuch · alles seit ${since}` }),
      Dom.el('div', { class: 'spend__top' }, [
        Dom.el('strong', { class: 'spend__big', text: money(book.gesamt) }),
        Dom.el('span', { class: 'setup__meta', text: `${book.buchungen} Buchungen, keine geht verloren` })
      ]),
      Dom.el('ol', { class: 'order__parts' }, book.posten.map((item) => Dom.el('li', { class: 'order__part' }, [
        Dom.el('span', {}, [
          Dom.el('span', { text: label(item) }),
          item.teile.length ? Dom.el('span', { class: 'setup__meta', text: ` · ${item.teile.map(([number, value]) => `Teil ${number}: ${money(value)}`).join(' · ')}` }) : null
        ]),
        Dom.el('strong', { class: 'spend__rest', text: money(item.betrag) })
      ]))),
      Dom.el('div', { class: 'verdict__chips' }, Object.entries(book.modelle).map(([model, value]) => Dom.el('span', { class: 'verdict__chip', text: `${TowerView.MODEL_NAMES[model] || model} ${money(value)}` })))
    ]);
  }

  models(mix) {
    if (!mix) return null;
    const chips = Object.entries(mix.ziel).map(([model, target]) => {
      const actual = mix.anteile[model] || 0;
      const tone = !mix.bauten ? 'neutral' : actual > target + 10 ? 'danger' : actual > target ? 'warning' : 'success';
      return Dom.el('span', { class: `verdict__chip verdict__chip--${tone}`, text: `${TowerView.MODEL_NAMES[model] || model} ${Format.number(actual, 0)} % · Ziel ${target} %` });
    });
    return Dom.el('div', { class: 'forecast' }, [
      Dom.el('span', { class: 'cost__title', text: `Bauversuche je Modell · ${mix.bauten} in diesem Zeitraum` }),
      Dom.el('div', { class: 'verdict__chips' }, chips),
      Dom.el('span', { class: 'setup__meta', text: 'Von unten nach oben: Versuch 1 bis 3 Sonnet (kleine Teile zuerst einmal Haiku), 4 und 5 Opus, nur Versuch 6 Fable und höchstens 5 %, danach wieder Opus.' })
    ]);
  }

  forecast(estimate, order, kasse) {
    if (!estimate || !order) return null;
    const about = TowerView.about;
    const money = (value) => `${Format.number(value, 2)} $`;
    const stat = (label, value) => Dom.el('div', { class: 'cost__stat' }, [Dom.el('span', { class: 'setup__meta', text: label }), Dom.el('strong', { text: value })]);
    const goal = estimate.ziel;
    const stage = TowerView.stage(order);
    const current = estimate.je_teil === null
      ? `${stage}: bisher ${money(estimate.bisher)} · Schätzung je Teil, sobald der erste Teil fertig ist`
      : `${stage}: bisher ${money(estimate.bisher)} · ${about(estimate.je_teil)} je Teil · voraussichtlich ${about(estimate.gesamt)} für ${estimate.teile} Teile`;
    if (!goal) {
      return Dom.el('div', { class: 'forecast' }, [
        Dom.el('span', { class: 'cost__title', text: 'Einschätzung' }),
        Dom.el('p', { class: 'verdict__line', text: current })
      ]);
    }
    const end = TowerView.until(kasse.ende);
    const enough = goal.rest <= kasse.rest;
    const reach = Math.min(goal.von, Math.floor(goal.geschafft + kasse.rest / goal.je_abschnitt) + 1);
    const verdict = enough
      ? ['success', `Reicht: noch ${about(goal.rest)} nötig, ${money(kasse.rest)} übrig bis ${end}.`]
      : ['warning', `Reicht bis ${end} bis in Abschnitt ${reach}. Danach fehlen ${about(goal.rest - kasse.rest)}, ab ${end} geht es mit dem neuen Budget weiter.`];
    return Dom.el('div', { class: 'forecast' }, [
      Dom.el('span', { class: 'cost__title', text: `Endziel: ${goal.name}` }),
      Dom.el('div', { class: 'cost__stats' }, [stat('Bisher', money(goal.bisher)), stat('Voraussichtlich gesamt', about(goal.gesamt)), stat('Noch nötig', about(goal.rest))]),
      Dom.el('span', { class: `verdict__chip verdict__chip--${verdict[0]} forecast__verdict`, text: verdict[1] }),
      Dom.el('span', { class: 'setup__meta', text: `Hochgerechnet aus ${Format.number(goal.geschafft, 1)} von ${goal.von} Abschnitten · ${about(goal.je_abschnitt)} je Abschnitt` }),
      Dom.el('p', { class: 'verdict__line', text: current })
    ]);
  }

  static ASK = 90000;
  static RULES_HOLD = 600000;

  draft(kennung) {
    if (!this.drafts.has(kennung)) this.drafts.set(kennung, { edits: new Map(), adds: new Map(), editing: null });
    return this.drafts.get(kennung);
  }

  pending(draft) {
    return draft.edits.size + [...draft.adds.values()].reduce((sum, list) => sum + list.length, 0);
  }

  chests(regeln) {
    const known = new Map(regeln.system.map((item) => [item.titel.toLowerCase(), item]));
    const present = regeln.abschnitte.map((section) => {
      const kind = known.get(section.titel.toLowerCase()) || { art: '', hilfe: '' };
      return { key: `s${section.zeile}`, titel: section.titel, art: kind.art, hilfe: kind.hilfe, section };
    });
    const names = new Set(regeln.abschnitte.map((section) => section.titel.toLowerCase()));
    const missing = regeln.system.filter((item) => !names.has(item.titel.toLowerCase())).map((item) => ({ key: `k${item.titel}`, titel: item.titel, art: item.art, hilfe: item.hilfe, section: null }));
    return [...present, ...missing];
  }

  ruleCard(project) {
    const regeln = project.regeln;
    const draft = this.draft(project.kennung);
    const ordered = regeln.system.every((item) => regeln.abschnitte.some((section) => section.titel.toLowerCase() === item.titel.toLowerCase()));
    const count = this.pending(draft);
    return Dom.el('section', { class: 'card setup rules' }, [
      Dom.el('div', { class: 'setup__top' }, [
        Dom.el('span', { class: 'setup__title', text: 'Regeln' }),
        this.language(project),
        Dom.el('span', { class: 'setup__version', text: 'CLAUDE.md · nur auf dem Tower' }),
        Dom.el('span', { class: 'setup__state', text: `${regeln.regeln} Regeln · ${regeln.bewacht} bewacht` })
      ]),
      ...this.proposal(project, ordered),
      Dom.el('div', { class: 'rules__chests' }, this.chests(regeln).map((chest) => this.chest(chest, draft))),
      ...(count ? [Dom.el('div', { class: 'rules__bar' }, [
        Dom.el('span', { class: 'setup__meta', text: `${count} ${count === 1 ? 'Änderung' : 'Änderungen'}, noch nicht gespeichert` }),
        Dom.el('button', { class: 'setup__chip', type: 'button', dataset: { action: 'regeln.zuruecksetzen' }, text: 'Verwerfen' }),
        Dom.el('button', { class: 'setup__chip setup__chip--primary', type: 'button', dataset: { action: 'regeln.speichern' }, text: 'Speichern' })
      ])] : []),
      this.helper(project)
    ]);
  }

  proposal(project, ordered) {
    const vorschlag = project.regeln.vorschlag;
    const chip = (action, text, primary = false) => Dom.el('button', { class: `setup__chip${primary ? ' setup__chip--primary' : ''}`, type: 'button', dataset: { action }, text });
    const sent = this.rulesSent.get(project.kennung);
    if (sent && (sent.mark !== TowerView.rulesMark(project) || Date.now() - sent.zeit > TowerView.RULES_HOLD)) this.rulesSent.delete(project.kennung);
    else if (sent) return [Dom.el('div', { class: 'rules__note' }, [Dom.el('strong', { text: 'Wartet auf den Tower …' }), Dom.el('span', { class: 'setup__meta', text: TowerView.RULES_WAIT[sent.art] })])];
    if (vorschlag && vorschlag.status === 'läuft') return [Dom.el('div', { class: 'rules__note' }, [Dom.el('strong', { text: 'Sonnet sortiert die Regeln gerade ein …' }), Dom.el('span', { class: 'setup__meta', text: 'Das dauert ein paar Minuten. Du siehst das Ergebnis hier, bevor es gilt.' })])];
    if (vorschlag && vorschlag.status === 'vorschlag') {
      return [Dom.el('div', { class: 'rules__note rules__note--ready' }, [
        Dom.el('strong', { text: 'Vorschlag von Sonnet liegt bereit' }),
        Dom.el('span', { class: 'setup__meta', text: (vorschlag.abschnitte || []).map((section) => `${section.titel} ${section.zeilen.length}`).join(' · ') }),
        ...(vorschlag.aenderungen || []).slice(0, 5).map((text) => Dom.el('span', { class: 'setup__meta', text: `· ${text}` })),
        Dom.el('span', { class: 'rules__actions' }, [chip('regeln.verwerfen', 'Verwerfen'), chip('regeln.uebernehmen', 'Übernehmen', true)])
      ])];
    }
    const failed = vorschlag && vorschlag.status === 'gescheitert' ? [Dom.el('div', { class: 'rules__note' }, [Dom.el('strong', { text: 'Einsortieren hat nicht geklappt' }), Dom.el('span', { class: 'setup__meta', text: vorschlag.grund || '' })])] : [];
    if (ordered) return failed;
    return [...failed, Dom.el('div', { class: 'rules__note' }, [
      Dom.el('strong', { text: 'Noch nicht im Tower-System' }),
      Dom.el('span', { class: 'setup__meta', text: 'Sonnet sortiert alle Regeln einmal in die fünf Kästen. Nichts geht verloren, und du siehst das Ergebnis, bevor es gilt.' }),
      Dom.el('span', { class: 'rules__actions' }, [chip('regeln.ordnen', 'Einsortieren lassen', true)])
    ])];
  }

  chest(chest, draft) {
    const rules = chest.section ? chest.section.zeilen : [];
    const added = draft.adds.get(chest.key) || [];
    const adding = `neu|${chest.key}`;
    return Dom.el('div', { class: `chest chest--${chest.art || 'other'}` }, [
      Dom.el('div', { class: 'chest__head' }, [Dom.el('span', { class: 'chest__title', text: chest.titel }), Dom.el('span', { class: 'setup__meta', text: chest.hilfe || 'eigener Abschnitt' })]),
      Dom.el('div', { class: 'chest__body' }, [
        ...rules.map((rule) => this.brick(rule, chest, draft)),
        ...added.map((text, index) => (draft.editing === `a|${chest.key}|${index}` ? this.editor(`a|${chest.key}|${index}`, text) : Dom.el('button', { class: `brick brick--${chest.art || 'regel'} brick--new`, type: 'button', dataset: { action: 'regeln.bearbeiten', ziel: `a|${chest.key}|${index}` }, text }))),
        draft.editing === adding ? this.editor(adding, '') : Dom.el('button', { class: 'chest__add', type: 'button', dataset: { action: 'regeln.neu', ziel: chest.key }, 'aria-label': `Regel zu ${chest.titel} hinzufügen`, text: '+' })
      ]),
      ...(chest.section && chest.section.tabelle.length ? [Dom.el('span', { class: 'setup__meta', text: `dazu eine Tabelle mit ${chest.section.tabelle.length} Zeilen` })] : [])
    ]);
  }

  brick(rule, chest, draft) {
    const key = `r|${rule.zeile}`;
    const changed = draft.edits.has(rule.zeile);
    const value = changed ? draft.edits.get(rule.zeile) : rule.text;
    if (draft.editing === key) return this.editor(key, value ?? rule.text);
    const state = changed ? (value === null ? ' brick--removed' : ' brick--changed') : '';
    return Dom.el('button', { class: `brick brick--${chest.art || rule.art}${state}`, type: 'button', dataset: { action: 'regeln.bearbeiten', ziel: key } }, [
      Dom.el('span', { text: value ?? rule.text }),
      rule.waechter ? Dom.el('span', { class: 'brick__guard', role: 'img', 'aria-label': `Wächter: ${rule.waechter}`, text: '◆' }) : null
    ]);
  }

  editor(key, value) {
    return Dom.el('input', { class: 'input brick__edit', type: 'text', value, maxlength: 400, placeholder: 'Regel in einem Satz, leer = löschen', dataset: { edit: key } });
  }

  redrawRules(focus = '[data-edit]') {
    if (!this.current || !this.rulesNode || !this.rulesNode.isConnected) return;
    const next = this.ruleCard(this.current);
    this.rulesNode.replaceWith(next);
    this.rulesNode = next;
    const field = next.querySelector(focus);
    if (field) field.focus({ preventScroll: true });
  }

  edit(key) {
    if (!this.current) return;
    const open = this.rulesNode ? this.rulesNode.querySelector('[data-edit]') : null;
    if (open) this.keep(open.dataset.edit, open.value);
    this.draft(this.current.kennung).editing = key;
    this.redrawRules();
  }

  typed(event) {
    const field = event.target;
    if (!(field instanceof HTMLInputElement) || event.isComposing) return;
    if (field.dataset.edit && (event.key === 'Enter' || event.key === 'Escape')) {
      event.preventDefault();
      if (event.key === 'Enter') this.commit(field.dataset.edit, field.value);
      else this.edit(null);
      return;
    }
    if (field.dataset.field === 'budget' && (event.key === 'Enter' || event.key === 'Escape')) {
      event.preventDefault();
      const command = event.key === 'Enter' ? 'kasse.budget' : 'kasse.verwerfen';
      const button = [...this.box.querySelectorAll(`button[data-projekt="${field.dataset.projekt}"]`)].find((item) => item.dataset.action === command);
      if (button) this.commands[command](button);
      return;
    }
    if (field.dataset.field === 'helfer' && event.key === 'Enter') {
      event.preventDefault();
      this.consult();
    }
  }

  left(event) {
    const field = event.target;
    if (!(field instanceof HTMLInputElement) || !field.dataset.edit || !this.current) return;
    if (event.relatedTarget instanceof Element && this.rulesNode && this.rulesNode.contains(event.relatedTarget)) return;
    if (this.draft(this.current.kennung).editing === field.dataset.edit) this.commit(field.dataset.edit, field.value);
  }

  commit(key, raw) {
    this.keep(key, raw);
    this.redrawRules();
  }

  keep(key, raw) {
    const draft = this.draft(this.current.kennung);
    const text = raw.replace(/\s+/g, ' ').trim();
    const [kind, place, index] = key.split('|');
    draft.editing = null;
    if (kind === 'r') {
      const line = Number(place);
      const rule = this.current.regeln.abschnitte.flatMap((section) => section.zeilen).find((item) => item.zeile === line);
      if (!rule || text === rule.text) draft.edits.delete(line);
      else draft.edits.set(line, text || null);
    } else if (kind === 'a') {
      const list = [...(draft.adds.get(place) || [])];
      if (text) list[Number(index)] = text;
      else list.splice(Number(index), 1);
      if (list.length) draft.adds.set(place, list);
      else draft.adds.delete(place);
    } else if (kind === 'neu' && text) {
      draft.adds.set(place, [...(draft.adds.get(place) || []), text]);
    }
  }

  reset() {
    if (!this.current) return;
    this.drafts.delete(this.current.kennung);
    this.redrawRules();
  }

  compose(project) {
    const regeln = project.regeln;
    const draft = this.draft(project.kennung);
    const lines = regeln.text.split('\n');
    const skip = new Set();
    const replace = new Map();
    const after = new Map();
    const bullet = (text) => `- ${text}`;
    for (const section of regeln.abschnitte) {
      for (const rule of section.zeilen) {
        if (!draft.edits.has(rule.zeile)) continue;
        const value = draft.edits.get(rule.zeile);
        if (value === null) {
          for (let line = rule.zeile; line <= rule.bis; line += 1) skip.add(line);
          continue;
        }
        const raw = lines[rule.zeile];
        const prefix = (raw.match(/^\s*(?:[-*•]|\d+\.)\s+/) || ['- '])[0];
        const guard = rule.waechter && raw.includes(' Wächter: ') ? ` Wächter: ${rule.waechter}` : '';
        replace.set(rule.zeile, `${prefix}${value}${guard}`);
      }
      const added = draft.adds.get(`s${section.zeile}`);
      if (added) {
        const anchor = section.zeilen.length ? Math.max(...section.zeilen.map((rule) => rule.bis)) : section.zeile;
        after.set(anchor, [...(after.get(anchor) || []), ...added.map(bullet)]);
      }
    }
    const out = [...(after.get(-1) || [])];
    lines.forEach((line, index) => {
      if (!skip.has(index)) out.push(replace.has(index) ? replace.get(index) : line);
      if (after.has(index)) out.push(...after.get(index));
    });
    for (const item of regeln.system) {
      const added = draft.adds.get(`k${item.titel}`);
      if (added) out.push('', `## ${item.titel}`, ...added.map(bullet));
    }
    return out.join('\n');
  }

  async saveRules(target) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy')) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/regeln/speichern', { projekt: project.kennung, art: 'regeln-speichern', text: this.compose(project) }, { key: 'regeln-speichern' });
      this.drafts.delete(project.kennung);
      this.app.ui.toast.show('Gespeichert. Der Tower übernimmt die Regeln in ein paar Sekunden.', 'success');
      this.redrawRules();
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  static RULES_WAIT = {
    ordnen: 'Dein Auftrag ist angekommen. Sonnet beginnt mit dem Einsortieren, sobald der Tower frei ist.',
    uebernehmen: 'Wird übernommen, sobald der Tower frei ist.',
    verwerfen: 'Wird verworfen, sobald der Tower frei ist.'
  };

  static rulesMark(project) {
    const vorschlag = project.regeln && project.regeln.vorschlag;
    return vorschlag ? `${vorschlag.status}|${(vorschlag.aenderungen || []).join('|')}|${vorschlag.grund || ''}` : '';
  }

  async rulesRequest(target, art, message) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy') || this.rulesSent.has(project.kennung)) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post(`/regeln/${art}`, { projekt: project.kennung, art: `regeln-${art}` }, { key: `regeln-${art}:${project.kennung}` });
      this.rulesSent.set(project.kennung, { art, mark: TowerView.rulesMark(project), zeit: Date.now() });
      this.app.ui.toast.show(message, 'success');
      this.redraw();
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  helper(project) {
    const talk = this.talks.get(project.kennung) || [];
    const first = Math.max(0, talk.length - 6);
    return Dom.el('div', { class: 'helper' }, [
      Dom.el('div', { class: 'chest__head' }, [Dom.el('span', { class: 'chest__title', text: 'Helfer' }), Dom.el('span', { class: 'setup__meta', text: 'Haiku · sag in eigenen Worten, was gelten soll' })]),
      talk.length ? Dom.el('div', { class: 'helper__log' }, talk.slice(first).map((entry, offset) => this.message(entry, first + offset))) : null,
      Dom.el('div', { class: 'create__pair' }, [
        Dom.el('input', { class: 'input helper__input', type: 'text', maxlength: 1000, placeholder: 'z. B. „Im JS keine Kommentare“ oder „Was heißt Wächter?“', dataset: { field: 'helfer' } }),
        Dom.el('button', { class: 'setup__chip setup__chip--primary', type: 'button', dataset: { action: 'regeln.helfen' }, 'aria-busy': this.asking ? 'true' : null, text: 'Fragen' })
      ])
    ]);
  }

  message(entry, index) {
    if (entry.wer === 'du') return Dom.el('p', { class: 'helper__msg helper__msg--du', text: entry.text });
    return Dom.el('div', { class: `helper__msg${entry.busy ? ' helper__msg--busy' : ''}` }, [
      Dom.el('span', { text: entry.text }),
      ...(entry.bausteine || []).map((item, number) => Dom.el('button', { class: 'helper__chip', type: 'button', 'aria-pressed': item.eingefuegt ? 'true' : 'false', dataset: { action: 'regeln.einfuegen', nachricht: index, baustein: number }, text: `${item.eingefuegt ? '✓' : '+'} ${item.kasten}: ${item.text}` }))
    ]);
  }

  async consult() {
    const project = this.current;
    const field = this.rulesNode ? this.rulesNode.querySelector('[data-field="helfer"]') : null;
    const text = field ? field.value.trim() : '';
    if (!project || !text || this.asking) return;
    const talk = this.talks.get(project.kennung) || [];
    this.talks.set(project.kennung, talk);
    const verlauf = talk.filter((entry) => !entry.busy).slice(-6).map((entry) => ({ wer: entry.wer, text: entry.text }));
    const waiting = { wer: 'ki', text: 'Helfer denkt …', busy: true };
    talk.push({ wer: 'du', text }, waiting);
    this.asking = true;
    this.redrawRules('[data-field="helfer"]');
    try {
      const data = await this.app.api.post('/regeln/helfer', { projekt: project.kennung, text, verlauf }, { key: 'regeln-helfer', timeout: TowerView.ASK });
      Object.assign(waiting, { text: data.antwort, bausteine: data.bausteine, busy: false });
    } catch (failure) {
      Object.assign(waiting, { text: failure.message || 'Der Helfer ist gerade nicht erreichbar.', busy: false });
    } finally {
      this.asking = false;
      this.redrawRules('[data-field="helfer"]');
    }
  }

  insert(target) {
    if (!this.current) return;
    const talk = this.talks.get(this.current.kennung) || [];
    const entry = talk[Number(target.dataset.nachricht)];
    const item = entry && entry.bausteine ? entry.bausteine[Number(target.dataset.baustein)] : null;
    if (!item || item.eingefuegt) return;
    const chest = this.chests(this.current.regeln).find((candidate) => candidate.titel.toLowerCase() === item.kasten.toLowerCase());
    if (!chest) return;
    const draft = this.draft(this.current.kennung);
    draft.adds.set(chest.key, [...(draft.adds.get(chest.key) || []), item.text]);
    item.eingefuegt = true;
    this.redrawRules();
  }

  static MOMENT = {
    leer: 'Noch keine Aufnahme. Sie entsteht beim nächsten Prüflauf.',
    'läuft': 'Sonnet liest gerade Code und Regeln …',
    wartet: 'Wartet',
    gescheitert: 'Nicht gelungen'
  };

  static LAST = {
    voll: () => 'Zuletzt alles gelesen',
    nachtrag: (moment) => `Zuletzt ${moment.dateien} ${moment.dateien === 1 ? 'Datei' : 'Dateien'} nachgelesen`,
    regeln: () => 'Zuletzt nur Regeln eingearbeitet'
  };

  static money(value) {
    return `${Number(value || 0).toFixed(2).replace('.', ',')} $`;
  }

  static PHASES = [['holen', 'Holen'], ['zählen', 'Zählen'], ['lesen', 'Lesen'], ['schreiben', 'Schreiben']];

  static clock(seconds) {
    const value = Math.max(0, Number(seconds) || 0);
    return `${Math.floor(value / 60)}:${String(value % 60).padStart(2, '0')}`;
  }

  bar(percent) {
    return Dom.svg('svg', { class: 'meter', viewBox: '0 0 100 4', preserveAspectRatio: 'none', 'aria-hidden': 'true' }, [
      Dom.svg('rect', { class: 'meter__track', x: 0, y: 0, width: 100, height: 4, rx: 2 }),
      Dom.svg('rect', { class: 'meter__fill', x: 0, y: 0, width: Math.max(2, Math.min(100, percent)), height: 4, rx: 2 })
    ]);
  }

  intake(project, moment) {
    const progress = moment.fortschritt || { phase: moment.phase || 'holen', prozent: 2, gelesen: 0, gesamt: 1, schritt: '', sekunden: 0 };
    const current = TowerView.PHASES.findIndex(([key]) => key === progress.phase);
    const detail = progress.phase === 'lesen' ? `${progress.gelesen} von ~${progress.gesamt} Dateien gelesen` : progress.phase === 'schreiben' ? 'Die KI schreibt die Aufnahme' : progress.phase === 'zählen' ? 'Zeilen, Tests und Pakete werden gezählt' : 'Neuester Stand kommt von GitHub';
    return Dom.el('div', { class: 'intake', role: 'status', 'aria-live': 'polite' }, [
      Dom.el('div', { class: 'intake__panel' }, [
        Dom.el('div', { class: 'intake__top' }, [
          Dom.el('strong', { text: `Tower liest ${project.titel} ein` }),
          Dom.el('span', { class: 'intake__percent', text: `${progress.prozent} %` })
        ]),
        Dom.el('span', { class: 'setup__meta', text: 'Einmal alles lesen. Danach liest der Tower nur noch, was neu dazukommt.' }),
        Dom.el('ol', { class: 'intake__steps' }, TowerView.PHASES.map(([key, label], index) => Dom.el('li', { class: `intake__step${index < current ? ' intake__step--done' : index === current ? ' intake__step--now' : ''}`, text: `${index < current ? '✓ ' : ''}${label}` }))),
        this.bar(progress.prozent),
        Dom.el('div', { class: 'intake__line' }, [
          Dom.el('span', { text: detail }),
          Dom.el('span', { class: 'setup__meta', text: TowerView.clock(progress.sekunden) })
        ]),
        progress.schritt ? Dom.el('span', { class: 'intake__file', text: progress.schritt }) : null
      ])
    ]);
  }

  static count(value) {
    return Number(value || 0).toLocaleString('de-DE');
  }

  snapshot(project) {
    const moment = project.moment || { status: 'leer' };
    const facts = moment.fakten || {};
    const code = facts.code || {};
    const git = facts.git || {};
    const picture = moment.bild;
    const busy = moment.status === 'läuft';
    const note = moment.status === 'fertig' ? null : `${TowerView.MOMENT[moment.status] || ''}${moment.grund ? `: ${moment.grund}` : ''}`;
    const lines = (code.sprachen || []).reduce((sum, [, amount]) => sum + amount, 0);
    const list = (items) => Dom.el('ul', { class: 'moment__list' }, items.map((text) => Dom.el('li', { text })));
    const block = (title, children) => Dom.el('div', { class: 'moment__block' }, [Dom.el('span', { class: 'setup__heading', text: title }), ...children]);
    const tile = (value, label) => Dom.el('div', { class: 'moment__tile' }, [Dom.el('strong', { text: value }), Dom.el('span', { class: 'setup__meta', text: label })]);
    return Dom.el('section', { class: 'card setup moment' }, [
      Dom.el('div', { class: 'setup__top' }, [
        Dom.el('span', { class: 'setup__title', text: 'Momentaufnahme' }),
        this.language(project),
        Dom.el('span', { class: 'setup__version', text: git.sha ? `${git.sha} · ${git.zeit}` : '' }),
        Dom.el('span', { class: 'setup__state' }, [this.dot(busy ? 'prüft' : picture ? 'verbunden' : 'leer'), moment.bild_zeit && moment.bild_zeit !== '–' ? moment.bild_zeit : 'neu'])
      ]),
      this.currentVersion(project, facts),
      this.preview(project),
      busy && moment.modus !== 'voll' && moment.fortschritt ? Dom.el('div', { class: 'moment__note moment__note--busy' }, [
        Dom.el('span', { text: moment.modus === 'regeln' ? 'Neue Regeln werden eingearbeitet …' : `Liest nur ${moment.fortschritt.gesamt} geänderte ${moment.fortschritt.gesamt === 1 ? 'Datei' : 'Dateien'} nach … ${moment.fortschritt.prozent} %` }),
        this.bar(moment.fortschritt.prozent)
      ]) : note ? Dom.el('p', { class: `moment__note${busy ? ' moment__note--busy' : ''}`, text: note }) : null,
      Dom.el('div', { class: 'moment__body' }, [
        ...(picture ? [
          Dom.el('p', { class: 'moment__lead', text: picture.kurz }),
          picture.kann.length ? block('Kann schon', [list(picture.kann)]) : null,
          picture.teile.length ? block('Bausteine', [Dom.el('div', { class: 'moment__parts' }, picture.teile.map((part) => Dom.el('div', { class: 'moment__part' }, [Dom.el('strong', { text: part.name }), Dom.el('span', { class: 'setup__meta', text: part.was })])))]) : null,
          picture.stand ? block('Stand', [Dom.el('p', { text: picture.stand })]) : null,
          picture.offen.length ? block('Offen', [list(picture.offen)]) : null
        ] : []),
        facts.chronik ? block('Versionen · was wurde gemacht', [
          Dom.el('div', { class: 'moment__versions' }, facts.chronik.eintraege.slice(0, 6).map((entry) => Dom.el('div', { class: 'moment__version' }, [
            Dom.el('span', { class: 'moment__tag', text: entry.version || 'neu' }),
            Dom.el('div', { class: 'moment__what' }, [Dom.el('span', { class: 'setup__meta', text: entry.datum }), ...entry.punkte.map((text) => Dom.el('span', { text }))])
          ]))),
          facts.chronik.im_repo ? null : Dom.el('div', { class: 'moment__repo' }, [Dom.el('span', { class: 'setup__meta', text: 'CHANGELOG.md fehlt auf GitHub. Bis dahin stammt die Liste aus der Git-Geschichte.' }), this.chip('chronik.einrichten', 'Anlegen')])
        ]) : null,
        this.doing(project) ? block('Wird gemacht', this.doing(project)) : null,
        ...(facts.code ? [block('Zahlen', [
          Dom.el('div', { class: 'moment__tiles' }, [tile(TowerView.count(lines), 'Zeilen'), tile(TowerView.count(code.tests), 'Tests'), tile(TowerView.count(code.unsafe), 'unsafe'), tile(TowerView.count(git.commits), 'Commits')]),
          Dom.el('div', { class: 'moment__chips' }, [
            ...(facts.pakete || []).map((item) => Dom.el('span', { class: 'moment__chip moment__chip--crate', text: `${item.name} ${item.version}` })),
            ...(code.sprachen || []).map(([name, amount]) => Dom.el('span', { class: 'moment__chip', text: `${name} ${TowerView.count(amount)}` }))
          ]),
          git.betreff ? Dom.el('span', { class: 'setup__meta', text: `Letzter Commit: ${git.betreff}` }) : null
        ])] : [])
      ]),
      Dom.el('div', { class: 'moment__foot' }, [
        Dom.el('span', { class: 'setup__meta', text: picture ? `${TowerView.LAST[moment.modus] ? TowerView.LAST[moment.modus](moment) : 'Sonnet'} · ${TowerView.money(moment.kosten)} · gesamt ${TowerView.money(moment.gesamtkosten ?? moment.kosten)}` : 'Sonnet liest einmal alles, Haiku danach nur Neues' }),
        Dom.el('button', { class: 'setup__chip', type: 'button', dataset: { action: 'moment.aufnehmen' }, 'aria-busy': busy ? 'true' : null, text: 'Alles neu lesen' })
      ])
    ]);
  }

  static ACTIVE = ['neu', 'baut', 'veröffentlicht gerade', 'pausiert'];

  currentVersion(project, facts) {
    const release = project.veroeffentlichung;
    const known = ((facts.pakete || [])[0] || {}).version;
    const banner = (tone, title, detail) => Dom.el('div', { class: `release release--${tone}` }, [Dom.el('strong', { text: title }), detail ? Dom.el('span', { class: 'setup__meta', text: detail }) : null]);
    if (release && ['wartet', 'läuft', 'nacharbeit', 'frage'].includes(release.status)) return banner('busy', `Version ${release.version} kommt: ${TowerView.RELEASE[release.status]}`, release.titel);
    if (release && release.status === 'veröffentlicht' && release.paket) return banner('fresh', `Version ${release.version} ist jetzt aktuell`, `${release.titel} · ${release.zeit}`);
    if (release && ['verworfen', 'gescheitert'].includes(release.status)) return banner('fail', `Version ${release.version} wurde nicht veröffentlicht`, release.meldung || release.titel);
    return known ? banner('plain', `Aktuell: Version ${known}`, '') : null;
  }

  preview(project) {
    const view = project.vorschau;
    if (!view || view.zustand === 'keine') return null;
    const address = view.port ? `http://${location.hostname}:${view.port}/` : '';
    const live = view.zustand === 'läuft' && address;
    const title = live ? 'Vorschau läuft' : view.zustand === 'baut' ? 'Vorschau wird gebaut …' : 'Vorschau steht still';
    const detail = [view.meldung || address.replace('http://', '').replace(/\/$/, ''), view.sha, view.zeit].filter((part) => part && part !== '–').join(' · ');
    return Dom.el('div', { class: `release preview release--${live ? 'fresh' : view.zustand === 'baut' ? 'busy' : 'fail'}` }, [
      Dom.el('span', { class: 'preview__text' }, [Dom.el('strong', { text: title }), Dom.el('span', { class: 'setup__meta', text: detail })]),
      live ? Dom.el('a', { class: 'btn btn--primary btn--sm', href: address, target: '_blank', rel: 'noopener noreferrer', text: 'Öffnen' }) : null
    ]);
  }

  static mark(order) {
    return order ? `${order.status}|${order.zeit}|${order.text}` : '';
  }

  queue(project) {
    this.waiting.set(project.kennung, TowerView.mark(project.auftrag));
    this.redraw();
  }

  doing(project) {
    const order = project.auftrag;
    const plan = project.roadmap && project.roadmap.plan;
    if (order) {
      const states = { 'prüft': 'wird eingeschätzt', 'eingeschätzt': 'eingeschätzt, wird gleich gebaut', neu: 'freigegeben', baut: 'wird gebaut', 'veröffentlicht gerade': 'wird veröffentlicht', pausiert: 'pausiert' };
      const parts = order.teile || [];
      return [
        this.goal(order),
        Dom.el('p', {}, [Dom.el('strong', { text: `Auftrag ${states[order.status] || order.status}: ` }), order.text]),
        parts.length ? Dom.el('span', { class: 'setup__meta', text: `${parts.filter((part) => part.status === 'veröffentlicht').length} von ${parts.length} Teilen in ${TowerView.stage(order)} veröffentlicht` }) : null
      ];
    }
    if (plan && plan.naechste.length) return [Dom.el('ul', { class: 'moment__list' }, plan.naechste.slice(0, 2).map((text) => Dom.el('li', { text: `Als Nächstes laut Roadmap: ${text}` })))];
    return null;
  }

  static VERDICT = {
    vorhanden: { nein: ['Neu', 'success'], teilweise: ['Teilweise da', 'warning'], ja: ['Gibt es schon', 'danger'] },
    aufwand: { klein: ['Aufwand klein', 'success'], mittel: ['Aufwand mittel', 'warning'], 'groß': ['Aufwand groß', 'danger'] },
    empfehlung: { bauen: ['Empfehlung: bauen', 'success'], anpassen: ['Empfehlung: anpassen', 'warning'], lassen: ['Empfehlung: lassen', 'danger'] }
  };

  note(event) {
    const field = event.target;
    if (field instanceof HTMLTextAreaElement && field.dataset.field === 'auftrag' && this.current) this.orders.set(this.current.kennung, field.value);
    if (field instanceof HTMLInputElement && field.dataset.field === 'budget') this.typedBudget(field);
  }

  redraw(focus) {
    this.drawn = null;
    this.render();
    const field = focus ? this.box.querySelector(focus) : null;
    if (field) field.focus({ preventScroll: true });
  }

  prefill(text) {
    if (!this.current || !text) return;
    this.orders.set(this.current.kennung, text);
    this.redraw('[data-field="auftrag"]');
  }

  chip(action, text, extra = {}) {
    return Dom.el('button', { class: `setup__chip${extra.primary ? ' setup__chip--primary' : ''}`, type: 'button', dataset: { action, ...(extra.data || {}) }, text });
  }

  verdict(result) {
    const chips = Object.entries(TowerView.VERDICT).map(([key, table]) => {
      const [label, tone] = table[result[key]] || [result[key], 'neutral'];
      return Dom.el('span', { class: `verdict__chip verdict__chip--${tone}`, text: label });
    });
    const conflicts = result.konflikte || [];
    const line = (label, text) => (text ? Dom.el('p', { class: 'verdict__line' }, [Dom.el('strong', { text: `${label} ` }), text]) : null);
    return Dom.el('div', { class: 'verdict' }, [
      Dom.el('strong', { class: 'verdict__title', text: result.titel || 'Einschätzung' }),
      Dom.el('div', { class: 'verdict__chips' }, chips),
      line('Bringt:', result.nutzen),
      line('Steckt schon in:', result.wo),
      line('Risiko:', result.risiko),
      line('Warum:', result.grund),
      ...conflicts.map((conflict) => Dom.el('div', { class: 'verdict__conflict' }, [
        Dom.el('strong', { text: 'Verstößt gegen eine Regel' }),
        Dom.el('span', { class: 'verdict__old', text: conflict.regel }),
        Dom.el('span', { class: 'verdict__new', text: conflict.neu ? `Neu: ${conflict.neu}` : 'Neu: Regel streichen' }),
        Dom.el('span', { class: 'setup__meta', text: conflict.warum })
      ])),
      Dom.el('div', { class: 'rules__actions' }, conflicts.length ? [
        this.chip('auftrag.verwerfen', 'Verwerfen'),
        this.chip('auftrag.vorlage', 'Auftrag anpassen', { data: { text: result.besser || this.current.auftrag.text } }),
        this.chip('auftrag.bauen', 'Regel ändern und bauen', { primary: true, data: { regeln: 'ja' } })
      ] : [
        this.chip('auftrag.verwerfen', 'Verwerfen'),
        this.chip('auftrag.vorlage', 'Anpassen', { data: { text: result.besser || this.current.auftrag.text } }),
        this.chip('auftrag.bauen', 'Bauen', { primary: true })
      ]),
      Dom.el('span', { class: 'setup__meta', text: `Sonnet · ${TowerView.money(result.kosten)}` })
    ]);
  }

  static stage(order) {
    const goal = order.ziel;
    const title = (goal && goal.titel) || (order.einschaetzung && order.einschaetzung.titel) || '';
    if (goal) return `Abschnitt ${goal.abschnitt}${title ? ` „${title}“` : ''}`;
    return title ? `„${title}“` : 'diesem Auftrag';
  }

  static part(order, number, total) {
    return `Teil ${number} von ${total} in ${TowerView.stage(order)}`;
  }

  goal(order) {
    const goal = order && order.ziel;
    if (!goal) return null;
    const parts = order.teile || [];
    const done = parts.filter((part) => part.status === 'veröffentlicht').length;
    const percent = Math.round(((goal.abschnitt - 1 + (parts.length ? done / parts.length : 0)) / goal.von) * 100);
    return Dom.el('div', { class: 'order__goal' }, [
      Dom.el('p', { class: 'verdict__line' }, [Dom.el('strong', { text: 'Endziel: ' }), goal.name]),
      Dom.el('span', { class: 'setup__meta', text: `Abschnitt ${goal.abschnitt} von ${goal.von} · ${percent} % vom Endziel geschafft` }),
      this.bar(percent)
    ]);
  }

  pulse(project) {
    const order = project ? project.auftrag : null;
    const state = order ? order.live : null;
    const node = this.box.querySelector('.live');
    if (!state && !node) return true;
    if (!state || !node) return false;
    Dom.adopt(node, this.progress(state, order));
    return true;
  }

  progress(state, order) {
    if (!state) return null;
    const verbs = { tut: '', denkt: 'denkt: ', start: '', ende: '' };
    const who = state.modell ? `${state.modell.charAt(0).toUpperCase()}${state.modell.slice(1)} ` : '';
    const step = state.text ? `${who}${verbs[state.art] ?? ''}${state.text}` : 'Wartet auf den ersten Schritt …';
    const eta = state.rest ? `${state.rest} · fertig um ${state.fertig_um}` : 'Schätzung nach dem ersten Teil';
    return Dom.el('div', { class: 'live', role: 'status', 'aria-live': 'polite' }, [
      Dom.el('div', { class: 'live__top' }, [
        Dom.el('span', { class: 'live__pulse', 'aria-hidden': 'true' }),
        Dom.el('strong', { class: 'live__title', text: `${TowerView.part(order, state.teil, state.teile)} · ${state.fortschritt} %` }),
        Dom.el('span', { class: 'setup__meta live__eta', text: eta })
      ]),
      this.bar(state.fortschritt),
      Dom.el('span', { class: 'live__step', text: step }),
      Dom.el('span', { class: 'setup__meta', text: [state.seit ? `Teil läuft seit ${state.seit}` : '', state.vor ? `letzter Schritt vor ${state.vor}` : ''].filter(Boolean).join(' · ') })
    ]);
  }

  running(order) {
    const parts = order.teile || [];
    const marks = { veröffentlicht: 'verbunden', 'in Arbeit': 'prüft', 'nicht grün geworden': 'Fehler' };
    const builder = order.live && order.live.modell ? `${order.live.modell.charAt(0).toUpperCase()}${order.live.modell.slice(1)}` : 'Die KI';
    const titles = { neu: 'Wartet auf den nächsten grünen Prüflauf, dann plant Opus', baut: parts.length ? `${builder} baut ${TowerView.part(order, Math.min(order.aktuell + 1, parts.length), parts.length)}` : 'Opus plant', 'veröffentlicht gerade': 'Wird veröffentlicht', pausiert: 'Pausiert' };
    return Dom.el('div', { class: 'verdict' }, [
      this.goal(order),
      Dom.el('strong', { class: 'verdict__title', text: titles[order.status] || order.status }),
      Dom.el('p', { class: 'verdict__line', text: order.text }),
      order.grund ? Dom.el('span', { class: 'setup__meta', text: order.grund }) : null,
      this.progress(order.live, order),
      parts.length ? Dom.el('ol', { class: 'order__parts' }, parts.map((part) => Dom.el('li', { class: 'order__part' }, [this.dot(marks[part.status] || 'leer'), Dom.el('span', { text: part.titel || part.text }), part.version ? Dom.el('span', { class: 'setup__meta', text: part.version }) : null]))) : null,
      Dom.el('div', { class: 'rules__actions' }, [this.chip('auftrag.abbrechen', 'Abbrechen')])
    ]);
  }

  order(project) {
    const order = project.auftrag;
    const result = order && order.einschaetzung;
    const roadmap = project.roadmap || { status: 'leer' };
    const plan = roadmap.plan;
    const seen = TowerView.mark(order);
    if (this.waiting.has(project.kennung) && this.waiting.get(project.kennung) !== seen) this.waiting.delete(project.kennung);
    const queued = this.waiting.has(project.kennung);
    const busy = queued || (order && (order.status === 'prüft' || TowerView.ACTIVE.includes(order.status)));
    let current = null;
    if (queued) current = Dom.el('p', { class: 'moment__note moment__note--busy', text: 'Wartet auf den Tower … Er übernimmt deinen Wunsch, sobald er frei ist.' });
    else if (order && order.status === 'prüft') current = Dom.el('p', { class: 'moment__note moment__note--busy', text: 'Sonnet schätzt ein: Gibt es das schon? Was bringt es? Passt es zu den Regeln? …' });
    else if (order && order.status === 'eingeschätzt' && result && result.status === 'fertig') current = this.verdict(result);
    else if (order && order.status === 'eingeschätzt') current = Dom.el('div', { class: 'verdict' }, [Dom.el('strong', { class: 'verdict__title', text: 'Einschätzung nicht möglich' }), Dom.el('span', { class: 'setup__meta', text: (result && result.grund) || '' }), Dom.el('div', { class: 'rules__actions' }, [this.chip('auftrag.verwerfen', 'Verwerfen'), this.chip('auftrag.bauen', 'Trotzdem bauen', { primary: true })])]);
    else if (busy) current = this.running(order);
    const block = (title, children) => Dom.el('div', { class: 'moment__block' }, [Dom.el('span', { class: 'setup__heading', text: title }), ...children]);
    return Dom.el('section', { class: 'card setup order' }, [
      Dom.el('div', { class: 'setup__top' }, [
        Dom.el('span', { class: 'setup__title', text: 'Auftrag' }),
        this.language(project),
        Dom.el('span', { class: 'setup__version', text: 'ROADMAP.md · nur auf dem Tower' }),
        Dom.el('span', { class: 'setup__state', text: plan ? `Reife ${plan.reife}/100` : '' })
      ]),
      busy ? null : Dom.el('div', { class: 'order__ask' }, [
        Dom.el('textarea', { class: 'input order__input', rows: 2, maxlength: 2000, placeholder: 'Was soll das Projekt neu können?', dataset: { field: 'auftrag' }, text: this.orders.get(project.kennung) || '' }),
        this.chip('auftrag.einschaetzen', 'Einschätzen', { primary: true })
      ]),
      current,
      (project.warteschlange || []).length ? block(`Warteschlange · ${project.warteschlange.length}`, [Dom.el('ol', { class: 'order__steps' }, project.warteschlange.map((item) => Dom.el('li', { class: 'setup__meta', text: item.text })))]) : null,
      Dom.el('div', { class: 'moment__body' }, [
        ...(plan ? [
          block('Einschätzung', [Dom.el('p', { text: plan.einschaetzung }), this.bar(plan.reife)]),
          Dom.el('div', { class: 'order__pair' }, [
            block('Stärken', [Dom.el('ul', { class: 'moment__list' }, plan.staerken.map((text) => Dom.el('li', { text })))]),
            block('Schwächen', [Dom.el('ul', { class: 'moment__list moment__list--weak' }, plan.schwaechen.map((text) => Dom.el('li', { text })))])
          ]),
          block('Gabelungen · wohin geht das Projekt?', [Dom.el('div', { class: 'order__forks' }, plan.gabelungen.map((fork) => Dom.el('button', { class: 'fork', type: 'button', dataset: { action: 'auftrag.vorlage', text: fork.auftrag } }, [
            Dom.el('strong', { text: fork.titel }),
            Dom.el('span', { text: fork.weg }),
            Dom.el('span', { class: 'fork__pro', text: `+ ${fork.dafuer}` }),
            Dom.el('span', { class: 'fork__con', text: `− ${fork.dagegen}` }),
            Dom.el('span', { class: 'fork__take', text: 'Als Auftrag übernehmen →' })
          ])))]),
          block('Nächste Schritte', [Dom.el('ol', { class: 'order__steps' }, plan.naechste.map((text) => Dom.el('li', {}, [Dom.el('button', { class: 'order__step', type: 'button', dataset: { action: 'auftrag.vorlage', text }, text })])))])
        ] : [Dom.el('p', { class: 'setup__meta', text: roadmap.status === 'läuft' ? 'Sonnet schätzt das Projekt ein …' : roadmap.grund || 'Die Roadmap entsteht nach der ersten Momentaufnahme.' })])
      ]),
      Dom.el('div', { class: 'moment__foot' }, [
        Dom.el('span', { class: 'setup__meta', text: plan ? `Sonnet · ${roadmap.zeit} · ${TowerView.money(roadmap.kosten)}` : 'Sonnet' }),
        Dom.el('button', { class: 'setup__chip', type: 'button', dataset: { action: 'roadmap.pflegen' }, 'aria-busy': roadmap.status === 'läuft' ? 'true' : null, text: 'Neu einschätzen' })
      ])
    ]);
  }

  async assess(target) {
    const project = this.current;
    const text = (this.orders.get(project ? project.kennung : '') || '').trim();
    if (!project || target.hasAttribute('aria-busy')) return;
    if (text.length < 10) {
      this.app.ui.toast.show('Beschreibe den Auftrag in mindestens 10 Zeichen.', 'warning');
      return;
    }
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/auftrag', { projekt: project.kennung, text }, { key: `auftrag:${project.kennung}` });
      this.orders.delete(project.kennung);
      this.queue(project);
      this.app.ui.toast.show('Sonnet schätzt den Auftrag ein, danach wird er von selbst gebaut.', 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  async decide(target, art, rules) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy')) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post(`/auftrag/${art}`, { projekt: project.kennung, art: `auftrag-${art}`, regeln: rules }, { key: `auftrag-entscheiden:${project.kennung}` });
      this.queue(project);
      this.app.ui.toast.show(art === 'bauen' ? (rules ? 'Regel wird angepasst, der Auftrag ist freigegeben.' : 'Freigegeben. Opus plant beim nächsten grünen Lauf.') : 'Verworfen.', 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  async cancelOrder(target) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy')) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/auftrag/abbrechen', { projekt: project.kennung }, { key: `auftrag-abbrechen:${project.kennung}` });
      this.queue(project);
      this.app.ui.toast.show('Der Auftrag wird abgebrochen.', 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  async wish(target, path, art, message) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy')) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post(path, { projekt: project.kennung, art }, { key: `${art}:${project.kennung}` });
      this.app.ui.toast.show(message, 'success');
    } finally {
      target.removeAttribute('aria-busy');
    }
  }

  async retake(target) {
    const project = this.current;
    if (!project || target.hasAttribute('aria-busy')) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.post('/moment', { projekt: project.kennung }, { key: `moment:${project.kennung}` });
      this.app.ui.toast.show('Sonnet liest das ganze Projekt neu. Das dauert ein paar Minuten.', 'success');
    } catch (failure) {
      target.removeAttribute('aria-busy');
      throw failure;
    }
  }

  static HOLD = 1500;

  hold(event) {
    const target = Dom.closest(event, '[data-hold]');
    if (!target || target.hasAttribute('aria-busy') || event.button > 0) return;
    const fill = target.querySelector('.hold__fill');
    const release = () => Animate.stop(fill);
    const ends = ['pointerup', 'pointerleave', 'pointercancel'];
    ends.forEach((name) => target.addEventListener(name, release, { once: true, passive: true }));
    Animate.run(fill, [{ transform: 'scaleX(0)' }, { transform: 'scaleX(1)' }], { duration: TowerView.HOLD, easing: 'linear' }).then((done) => {
      ends.forEach((name) => target.removeEventListener(name, release));
      if (done && target.isConnected) Promise.resolve(this.commands[target.dataset.hold](target)).catch((error) => this.app.ui.fail(error));
    });
  }

  static CHECKS = { format: 'Format', clippy: 'Clippy', tests: 'Tests', miri: 'Miri', 'miri-web': 'Miri Web', fuzz: 'Fuzz', syntax: 'Python', javascript: 'JS', ordnung: 'Ordnung' };

  static RELEASE = { wartet: 'GitHub-Tests laufen', 'läuft': 'wird veröffentlicht', 'veröffentlicht': 'veröffentlicht', verworfen: 'nicht veröffentlicht', gescheitert: 'Veröffentlichen gescheitert', nacharbeit: 'wird nachgebessert', frage: 'wird nachgebessert' };

  checks(project) {
    const marks = { 'grün': 'verbunden', rot: 'Fehler', 'läuft': 'prüft' };
    const release = project.veroeffentlichung;
    const label = { 'grün': 'alles grün', rot: 'rot', 'läuft': 'prüft gerade', fehlt: 'nicht eingerichtet' }[project.ergebnis] || project.ergebnis;
    return this.section('Prüfung', `${label} · ${project.letzter} · nächste ${project.naechster}`, [
      Dom.el('div', { class: 'checks' }, (project.pruefungen || []).map((check) => Dom.el('div', { class: `check${['miri', 'miri-web', 'fuzz'].includes(check.name) ? ' check--deep' : ''}` }, [
        this.dot(marks[check.stand] || 'leer'),
        Dom.el('strong', { text: TowerView.CHECKS[check.name] || check.name }),
        Dom.el('span', { class: 'setup__meta', text: check.stand === 'grün' ? check.erfolg.slice(5).replace(/^(\d\d)-(\d\d)/, '$2.$1.') : check.stand })
      ]))),
      release ? Dom.el('div', { class: 'setup__line' }, [
        this.dot({ 'veröffentlicht': 'verbunden', wartet: 'prüft', 'läuft': 'prüft', nacharbeit: 'prüft', frage: 'prüft' }[release.status] || 'Fehler'),
        Dom.el('span', { text: `${release.paket ? `Version ${release.version}` : 'Nur GitHub'}: ${TowerView.RELEASE[release.status] || release.status}` }),
        Dom.el('span', { class: 'setup__meta', text: release.meldung || release.zeit })
      ]) : null
    ]);
  }

  section(title, aside, children) {
    return Dom.el('div', { class: 'setup__section' }, [
      Dom.el('div', { class: 'setup__head' }, [Dom.el('span', { class: 'setup__heading', text: title }), Dom.el('span', { class: 'setup__meta', text: aside })]),
      ...children
    ]);
  }

  dot(state) {
    return Dom.el('span', { class: `dot dot--${TowerView.marks[state] || 'neutral'}`, role: 'img', 'aria-label': state });
  }

  setup(project, keys, general) {
    const setup = project.einrichtung;
    const github = this.key(keys, 'github-token');
    const crates = this.key(keys, 'crates-token');
    const own = this.key(keys, 'anthropic-key');
    const shared = this.key(general, 'anthropic-key');
    const ai = own.state === 'fehlt' ? shared : own;
    const ready = [github, crates, ai].every((item) => item.state === 'verbunden' || item.state === 'liegt drin');
    const crate = (item) => Dom.el('span', { class: 'setup__tag' }, [this.link(item.url, item.name), Dom.el('span', { class: 'setup__meta', text: item.erreichbar ? item.version : '?' })]);
    const place = (label, value) => Dom.el('div', { class: 'setup__place' }, [Dom.el('span', { class: 'setup__meta', text: label }), this.path(value)]);
    return Dom.el('section', { class: 'card setup' }, [
      Dom.el('div', { class: 'setup__top' }, [
        Dom.el('span', { class: 'setup__title', text: project.titel }),
        this.language(project),
        Dom.el('span', { class: 'setup__version', text: setup.version ? `v${setup.version}` : '' }),
        Dom.el('span', { class: 'setup__state' }, [this.dot(ready ? 'verbunden' : 'fehlt'), ready ? 'bereit' : 'unvollständig'])
      ]),
      this.section('Verbindungen', '', [
        this.row('GitHub', github.state, [setup.repo_url ? this.link(setup.repo_url, project.github) : Dom.el('span', { class: 'setup__meta', text: 'kein Repository' })]),
        this.row('crates.io', crates.state, setup.crates.length ? setup.crates.map(crate) : [Dom.el('span', { class: 'setup__meta', text: 'keine Pakete' })]),
        this.row('Claude', ai.state, [Dom.el('span', { class: 'setup__meta', text: own.state === 'fehlt' ? 'Schlüssel aus dem Tresor' : 'eigener Schlüssel' })])
      ]),
      this.budget(project),
      this.checks(project),
      this.section('Tower', '', [place('prüfen', setup.ordner), place('veröffentlichen', setup.arbeitskopie)])
    ]);
  }
}

class NotFoundView extends View {
  get title() {
    return 'Nicht gefunden';
  }

  async build() {
    return Dom.el('div', { class: 'empty' }, [
      Dom.el('p', { class: 'empty__title', text: 'Seite nicht gefunden' }),
      Dom.el('p', { text: 'Diese Adresse gibt es nicht.' }),
      Dom.el('a', { class: 'btn btn--primary', href: '/', text: 'Zur Startseite' })
    ]);
  }
}

class LoginView extends View {
  get title() {
    return 'Anmelden';
  }

  async build() {
    const target = Auth.target(this.params.ziel);
    if (this.app.auth.account) {
      this.app.router.go(target, { replace: true });
      return Dom.el('div');
    }
    const form = Form.build([
      { name: 'email', label: 'E-Mail', type: 'email', required: true, max: 254, autocomplete: 'username' },
      { name: 'password', label: 'Passwort', type: 'password', required: true, max: 200, autocomplete: 'current-password' }
    ], { submit: 'Anmelden' });
    new Form(form, {
      submit: async (values) => {
        await this.app.auth.login(values);
        await this.app.router.go(target, { replace: true });
      }
    });
    return Dom.el('div', { class: 'stack narrow' }, [Dom.el('h1', { class: 'page-title', text: 'Anmelden' }), form]);
  }
}

class PasskeyView extends View {
  get title() {
    return 'Anmelden';
  }

  async build() {
    const gate = this.app.passkey;
    const target = Passkey.target(this.params.ziel);
    if (!gate.available) {
      return Dom.el('div', { class: 'stack narrow' }, [
        Dom.el('h1', { class: 'page-title', text: 'Anmelden' }),
        Dom.el('div', { class: 'alert alert--warning', role: 'alert' }, [Dom.el('p', { text: 'Dieses Gerät oder diese Adresse kann keine Passkeys verwenden. Bitte die Werft über https öffnen.' })])
      ]);
    }
    const enter = Form.build([], { submit: 'Mit Passkey anmelden' });
    new Form(enter, {
      submit: async () => {
        await gate.login();
        await this.app.router.go(target, { replace: true });
      }
    });
    const setup = Form.build([{ name: 'code', label: 'Einmaliger Code aus dem Terminal', required: true, max: 64, autocomplete: 'one-time-code' }], { submit: 'Passkey einrichten' });
    new Form(setup, {
      submit: async ({ code }) => {
        await gate.register(code);
        this.app.ui.toast.show('Passkey eingerichtet. Jetzt anmelden.', 'success');
        await gate.login();
        await this.app.router.go(target, { replace: true });
      }
    });
    return Dom.el('div', { class: 'stack narrow' }, [
      Dom.el('h1', { class: 'page-title', text: 'Anmelden' }),
      enter,
      Dom.el('h2', { class: 'section-title', text: 'Passkey einrichten' }),
      Dom.el('p', { class: 'hint', text: 'Den Code gibt das Terminal des Towers mit „werft passkey-code“ aus. Er gilt kurz und nur einmal.' }),
      setup
    ]);
  }
}

class AccountView extends View {
  get title() {
    return 'Konto';
  }

  async build() {
    const account = this.app.auth.account;
    const rows = [['Name', account.name], ['E-Mail', account.email], ['Rolle', account.role === 'admin' ? 'Admin' : 'Nutzer'], ['Mandant', account.tenant.name]];
    const form = Form.build([
      { name: 'current', label: 'Aktuelles Passwort', type: 'password', required: true, max: 200, autocomplete: 'current-password' },
      { name: 'password', label: 'Neues Passwort', type: 'password', required: true, minlength: 10, max: 200, autocomplete: 'new-password', hint: 'Mindestens 10 Zeichen.' },
      { name: 'repeat', label: 'Neues Passwort wiederholen', type: 'password', required: true, max: 200, autocomplete: 'new-password' }
    ], { submit: 'Passwort ändern' });
    new Form(form, {
      check: (values) => (values.repeat && values.repeat !== values.password ? { repeat: 'Stimmt nicht überein.' } : null),
      submit: async ({ current, password }, sender) => {
        await this.app.api.post('/auth/password', { current, password }, { key: 'auth-password' });
        sender.form.reset();
        this.app.ui.toast.show('Passwort geändert. Andere Geräte sind abgemeldet.', 'success');
      }
    });
    const links = [Dom.el('button', { class: 'btn btn--secondary', type: 'button', dataset: { action: 'auth.logout' }, text: 'Abmelden' })];
    if (this.app.auth.is('admin')) links.unshift(Dom.el('a', { class: 'btn btn--secondary', href: '/benutzer', text: 'Benutzer verwalten' }));
    return Dom.el('div', { class: 'stack narrow' }, [
      Dom.el('h1', { class: 'page-title', text: 'Konto' }),
      Dom.el('dl', { class: 'card card__body facts' }, rows.flatMap(([label, value]) => [Dom.el('dt', { text: label }), Dom.el('dd', { text: value })])),
      Dom.el('div', { class: 'cluster' }, links),
      Dom.el('h2', { class: 'section-title', text: 'Passwort ändern' }),
      form
    ]);
  }
}

class UsersView extends View {
  get title() {
    return 'Benutzer';
  }

  get commands() {
    return { 'user.toggle': (target) => this.toggle(target) };
  }

  async build() {
    const box = Dom.el('div');
    this.list = new List(box, {
      load: () => this.app.api.get('/users', { key: 'users' }),
      render: (users) => Dom.el('ul', { class: 'stack' }, users.map((user) => this.row(user))),
      empty: { title: 'Noch keine Benutzer.' }
    });
    const form = Form.build([
      { name: 'name', label: 'Name', required: true, max: 120 },
      { name: 'email', label: 'E-Mail', type: 'email', required: true, max: 254 },
      { name: 'password', label: 'Startpasswort', type: 'password', required: true, minlength: 10, max: 200, autocomplete: 'new-password', hint: 'Mindestens 10 Zeichen.' },
      { name: 'admin', label: 'Admin-Rechte', type: 'checkbox' }
    ], { submit: 'Benutzer anlegen' });
    new Form(form, {
      submit: async ({ admin, ...values }, sender) => {
        await this.app.api.post('/users', { ...values, role: admin ? 'admin' : 'user' }, { key: 'user-create' });
        sender.form.reset();
        this.app.ui.toast.show('Benutzer angelegt.', 'success');
        await this.list.reload();
      }
    });
    this.list.reload();
    return Dom.el('div', { class: 'stack narrow' }, [Dom.el('h1', { class: 'page-title', text: 'Benutzer' }), box, Dom.el('h2', { class: 'section-title', text: 'Neuer Benutzer' }), form]);
  }

  row(user) {
    const state = user.active ? (user.role === 'admin' ? ['info', 'Admin'] : ['success', 'Aktiv']) : ['neutral', 'Gesperrt'];
    const toggle = user.id === this.app.auth.account.id ? null : Dom.el('button', { class: 'btn btn--ghost btn--sm', type: 'button', dataset: { action: 'user.toggle', id: String(user.id), active: String(user.active) }, text: user.active ? 'Sperren' : 'Entsperren' });
    return Dom.el('li', { class: 'card card__body cluster' }, [
      Dom.el('div', { class: 'stack' }, [Dom.el('strong', { text: user.name }), Dom.el('span', { class: 'hint', text: user.email })]),
      Dom.el('span', { class: `badge badge--${state[0]}`, text: state[1] }),
      toggle
    ]);
  }

  async toggle(target) {
    if (this.app.ui.modal.isOpen) return;
    const active = target.dataset.active !== 'true';
    if (!active && !(await this.app.ui.modal.confirm({ title: 'Benutzer sperren?', text: 'Der Benutzer wird sofort abgemeldet.', ok: 'Sperren', danger: true }))) return;
    target.setAttribute('aria-busy', 'true');
    try {
      await this.app.api.patch(`/users/${target.dataset.id}`, { active }, { key: `user-${target.dataset.id}` });
      this.app.ui.toast.show(active ? 'Benutzer entsperrt.' : 'Benutzer gesperrt.', 'success');
      await this.list.reload();
    } finally {
      target.removeAttribute('aria-busy');
    }
  }
}

class Table extends Interface {
  static build({ columns, rows, sort = '', order = 'asc', label = '', onSort = null, onRow = null }) {
    const head = Dom.el('tr', {}, columns.map((column) => Table.header(column, sort, order, Boolean(onSort))));
    const body = Dom.el('tbody', {}, rows.map((row, index) => Dom.el('tr', { tabindex: onRow ? '0' : null, dataset: { index: String(index) } }, columns.map((column) => Dom.el('td', { text: column.format ? column.format(row[column.key], row) : String(row[column.key] ?? '–') })))));
    const table = Dom.el('table', { class: onRow ? 'table table--rows' : 'table', 'aria-label': label || null }, [Dom.el('thead', {}, [head]), body]);
    table.addEventListener('click', (e) => {
      const sorter = e.target.closest('[data-sort]');
      if (sorter && onSort) onSort(sorter.dataset.sort, sorter.dataset.sort === sort && order === 'asc' ? 'desc' : 'asc');
      const line = e.target.closest('tbody tr');
      if (line && onRow) onRow(rows[Number(line.dataset.index)]);
    });
    table.addEventListener('keydown', (e) => {
      const line = e.target.closest('tbody tr');
      if (e.key !== 'Enter' || !line || !onRow) return;
      e.preventDefault();
      onRow(rows[Number(line.dataset.index)]);
    });
    return Dom.el('div', { class: 'scroll-x' }, [table]);
  }

  static header(column, sort, order, sortable) {
    const active = column.key === sort;
    const state = active ? (order === 'desc' ? 'descending' : 'ascending') : null;
    const content = sortable ? Dom.el('button', { class: 'table__sort', type: 'button', dataset: { sort: column.key }, text: column.label }) : column.label;
    return Dom.el('th', { scope: 'col', 'aria-sort': state }, [content]);
  }
}

class ResourceView extends View {
  static types = { text: 'text', textarea: 'textarea', email: 'email', int: 'number', number: 'number', bool: 'checkbox', date: 'date', select: 'select' };
  static limit = 50;
  static wait = 300;

  constructor(app, params) {
    super(app, params);
    this.meta = null;
    this.query = { q: '', sort: '', order: 'asc', offset: 0 };
    this.total = 0;
    this.timer = 0;
  }

  get title() {
    return this.meta ? this.meta.plural : '';
  }

  get commands() {
    return {
      'resource.create': () => this.edit(null),
      'resource.page': (target) => this.page(Number(target.dataset.step))
    };
  }

  static display(field, value) {
    if (value === null || value === undefined || value === '') return '–';
    if (field.type === 'bool') return value ? 'Ja' : 'Nein';
    if (field.type === 'date') return Format.date(value);
    if (field.type === 'int') return Format.number(value);
    if (field.type === 'number') return Format.number(value, Number.isInteger(value) ? 0 : 2);
    if (field.type === 'select') return (field.options.find((option) => option.value === value) || { label: String(value) }).label;
    return String(value);
  }

  static spec(field) {
    return { name: field.name, label: field.label, type: ResourceView.types[field.type], required: field.required, min: field.min, max: field.max, step: field.type === 'int' ? 1 : null, options: field.options };
  }

  async build() {
    this.meta = await this.app.resource(this.params.resource);
    this.columns = this.meta.fields.filter((field) => field.type !== 'textarea');
    const box = Dom.el('div');
    this.pager = Dom.el('div', { class: 'cluster', hidden: true });
    this.list = new List(box, { load: () => this.load(), render: (items) => this.table(items) });
    const search = Dom.el('input', { class: 'input', type: 'search', name: 'q', placeholder: 'Suchen …', 'aria-label': `${this.meta.plural} durchsuchen` });
    search.addEventListener('input', () => this.search(search.value));
    this.list.reload();
    return Dom.el('div', { class: 'stack' }, [
      Dom.el('div', { class: 'cluster cluster--between' }, [
        Dom.el('h1', { class: 'page-title', text: this.meta.plural }),
        Dom.el('button', { class: 'btn btn--primary', type: 'button', dataset: { action: 'resource.create' }, text: `${this.meta.label} anlegen` })
      ]),
      search,
      box,
      this.pager
    ]);
  }

  leave() {
    clearTimeout(this.timer);
  }

  search(text) {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.query = { ...this.query, q: text.trim(), offset: 0 };
      this.list.reload();
    }, ResourceView.wait);
  }

  sort(key, order) {
    this.query = { ...this.query, sort: key, order, offset: 0 };
    this.list.reload();
  }

  page(step) {
    this.query = { ...this.query, offset: Math.max(0, this.query.offset + step * ResourceView.limit) };
    this.list.reload();
  }

  async load() {
    const params = new URLSearchParams({ limit: String(ResourceView.limit), offset: String(this.query.offset) });
    if (this.query.q) params.set('q', this.query.q);
    if (this.query.sort) {
      params.set('sort', this.query.sort);
      params.set('order', this.query.order);
    }
    const data = await this.app.api.get(`/${this.meta.name}?${params}`, { key: `resource-${this.meta.name}` });
    if (!data.items.length && this.query.offset > 0) {
      this.query = { ...this.query, offset: Math.max(0, this.query.offset - ResourceView.limit) };
      return this.load();
    }
    this.total = data.total;
    this.list.emptyState = this.query.q ? { title: 'Keine Treffer.', text: 'Andere Suche versuchen.' } : { title: `Noch keine ${this.meta.plural}.`, text: '', action: 'resource.create', label: `${this.meta.label} anlegen` };
    this.paging(data.items.length);
    return data.items;
  }

  paging(count) {
    const { offset } = this.query;
    this.pager.hidden = this.total <= ResourceView.limit;
    if (this.pager.hidden) return;
    const button = (step, text, disabled) => Dom.el('button', { class: 'btn btn--secondary btn--sm', type: 'button', dataset: { action: 'resource.page', step: String(step) }, disabled, text });
    Dom.clear(this.pager).append(
      button(-1, 'Zurück', offset === 0),
      Dom.el('span', { class: 'hint', text: `${Format.number(offset + 1)}–${Format.number(offset + count)} von ${Format.number(this.total)}` }),
      button(1, 'Weiter', offset + count >= this.total)
    );
  }

  table(items) {
    return Table.build({
      columns: this.columns.map((field) => ({ key: field.name, label: field.label, format: (value) => ResourceView.display(field, value) })),
      rows: items,
      sort: this.query.sort,
      order: this.query.order,
      label: this.meta.plural,
      onSort: (key, order) => this.sort(key, order),
      onRow: (item) => this.edit(item)
    });
  }

  async edit(item) {
    if (this.app.ui.modal.isOpen) return;
    const path = `/${this.meta.name}`;
    const options = { key: `resource-${this.meta.name}-save` };
    const result = await this.app.ui.modal.form({
      title: item ? `${this.meta.label} bearbeiten` : `${this.meta.label} anlegen`,
      fields: this.meta.fields.map((field) => ResourceView.spec(field)),
      values: item,
      ok: item ? 'Speichern' : 'Anlegen',
      submit: (values) => (item ? this.app.api.patch(`${path}/${item.id}`, values, options) : this.app.api.post(path, values, options)),
      remove: item ? () => this.app.api.delete(`${path}/${item.id}`, options) : null
    });
    if (result === null) return;
    this.app.ui.toast.show(result === Modal.removed ? 'Gelöscht.' : 'Gespeichert.', 'success');
    await this.list.reload();
  }
}

class Control extends Part {
  static level = 6;
}

class App extends Control {
  constructor() {
    super();
    Device.init();
    Compat.init();
    this.lock = new BrowserLock();
    this.store = new Store('app');
    this.theme = new Theme(this.store);
    this.api = new Api();
    this.connection = new Connection(document.querySelector('[data-role="offline"]'));
    this.ui = new UI(this);
    this.auth = new Auth(this, document.querySelector('[data-role="account"]'));
    this.passkey = new Passkey(this);
    this.push = new Eilmeldung(this);
    this.schema = null;
    this.api.onUnauthorized = () => (this.auth.account ? this.auth.expired() : this.passkey.required());
    this.router = new Router(this, document.querySelector('[data-role="page"]'));
    this.routes();
  }

  get name() {
    return this.router.base;
  }

  routes() {
    this.router
      .add('/', TowerView)
      .add(Passkey.path, PasskeyView)
      .missing(NotFoundView);
  }

  get commands() {
    return { ...this.theme.commands, ...this.auth.commands, ...this.passkey.commands, ...this.push.commands };
  }

  async resource(name) {
    if (!this.schema) {
      this.schema = this.api.get('/schema', { key: 'schema' }).catch((error) => {
        this.schema = null;
        throw error;
      });
    }
    const { resources } = await this.schema;
    const found = resources.find((resource) => resource.name === name);
    if (!found) throw new ApiError(404, 'not_found', 'Diese Liste gibt es nicht.');
    return found;
  }

  async dispatch(name, target, event) {
    const view = this.router.view;
    const handler = (view && view.commands[name]) || this.commands[name];
    if (!handler) {
      App.log('unknown', name);
      this.ui.toast.show(`Unbekannter Befehl: ${name}`, 'warning');
      return;
    }
    await handler(target, event);
  }

  async start() {
    if (!Compat.supported) {
      Compat.showUnsupported();
      return;
    }
    this.ui.bind();
    await this.router.start();
  }
}

new App().start();
