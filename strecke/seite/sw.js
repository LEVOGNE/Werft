class Part {
  static level = 0;
  static rules = [];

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

class Interface extends Part {
  static level = 5;
}

class Control extends Part {
  static level = 6;
}

class Alarm extends Foundation {
  static limits = { titel: 120, text: 320, ereignis: 40, projekt: 80, marke: 40 };
  static fallback = { titel: 'Werft', text: 'Es gibt eine neue Eilmeldung.', ereignis: '', projekt: '', marke: '' };
  static calm = 'auftrag_fertig';

  static read(data) {
    let raw = null;
    try {
      raw = data ? data.json() : null;
    } catch {
      raw = null;
    }
    const alarm = { ...Alarm.fallback };
    if (!raw || typeof raw !== 'object') return alarm;
    for (const [key, limit] of Object.entries(Alarm.limits)) {
      if (typeof raw[key] === 'string' && raw[key].trim() !== '') alarm[key] = raw[key].trim().slice(0, limit);
    }
    return alarm;
  }

  static urgent(alarm) {
    return alarm.ereignis !== '' && alarm.ereignis !== Alarm.calm;
  }
}

class Dienst extends Interface {
  static home = '/';
  static icon = '/icons/android-chrome-192x192.png';

  show(data) {
    const alarm = Alarm.read(data);
    const urgent = Alarm.urgent(alarm);
    return self.registration.showNotification(alarm.titel, {
      body: alarm.text,
      tag: `${alarm.ereignis}:${alarm.projekt}`,
      renotify: urgent,
      requireInteraction: urgent,
      icon: Dienst.icon,
      badge: Dienst.icon,
      lang: 'de',
      data: { url: Dienst.home }
    });
  }

  async open(notification) {
    notification.close();
    const target = new URL(notification.data && notification.data.url ? notification.data.url : Dienst.home, self.location.origin);
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const here = windows.find((client) => new URL(client.url).origin === target.origin);
    if (here) {
      await here.focus();
      return;
    }
    await self.clients.openWindow(target.href);
  }
}

class Waechter extends Control {
  constructor() {
    super();
    this.dienst = new Dienst();
  }

  bind() {
    self.addEventListener('install', (event) => event.waitUntil(self.skipWaiting()));
    self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
    self.addEventListener('push', (event) => event.waitUntil(this.dienst.show(event.data)));
    self.addEventListener('notificationclick', (event) => event.waitUntil(this.dienst.open(event.notification)));
  }
}

new Waechter().bind();
