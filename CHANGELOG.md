# Changelog

## 0.1.58 (2026-12-30)

- Behoben: Die Server-Beispieldateien werden jetzt zur Laufzeit am tatsächlichen Projektort gesucht, nicht an einem beim Übersetzen fest eingebauten Pfad.
- Behoben: Ein veralteter Pfad aus einem gelöschten Arbeitsbaum im gemeinsamen Zielordner führt nicht mehr zu fehlenden Dateien.

## 0.1.57 (2026-12-26)

- Behoben: Der Server-Test brach bei einem leeren Build ohne Fehlermeldung nach der Zeitgrenze ab, weil das Übersetzen mitgezählt wurde.
- Neu: Das Übersetzen läuft jetzt als eigener Schritt mit eigener Zeitgrenze von 60 Minuten, bevor die Tests starten.
- Geändert: Die Zeitgrenze der Prüfprofile (quick 10 Minuten) misst nur noch die Tests selbst.
- Geändert: Bereiche ohne Rust-Tests bekommen keinen Übersetzungsschritt, und die Regel mit ihrem Grund steht in `TESTPLAN.md`.

## 0.1.56 (2026-12-23)

- Übergroße Anfragen über 131072 Bytes werden in Python und Rust jetzt gleich beantwortet: Status 413 mit identischem Inhalt und identischen Kopfzeilen.
- Nicht unterstützte HTTP-Methoden wie PUT, DELETE und PATCH bekommen in beiden Fassungen dieselbe Fehlerseite mit Status 501, ohne Sicherheitskopfzeilen.
- JSON-Anfragen mit Byte-Order-Mark sowie in UTF-16 oder UTF-32 werden in der Rust-Fassung jetzt wie in der Python-Fassung gelesen.
- Fehlerantworten der KI-Funktionen (fehlender Schlüssel, gesperrte Kasse mit 503) sind in beiden Fassungen gleich; verbleibende Abweichungen in Randfällen stehen in TESTPLAN.md.

## 0.1.55 (2026-12-23)

- Projekte anlegen und entfernen: Ablauf, Fehlermeldungen und Grenzen (Projektanzahl, Bestätigung, laufende Aufträge) sind jetzt festgelegt.
- Projekt neu gründen: Alle vier Gründungswege und Ideen verschiedener Länge werden gleich behandelt.
- Projekt entfernen: Das Konto wird nur aus der Kasse des Prüfbenutzers gestrichen. Die Kopie im Seitenordner bleibt bestehen.

## Unveröffentlicht

- Der Vergleich zwischen Python und Rust deckt jetzt auch das Anlegen, Gründen und Entfernen von Projekten ab, samt Fehlerfällen wie doppeltem Repo, voller Projektliste, überschrittenem Gesamtbudget sowie Entfernen bei laufendem Auftrag oder offener Freigabe. Es gab keine Abweichung im Verhalten.
- Neuer Test in `tests::server`, der diese Grenzen auf der Rust-Seite festhält.
- Der Vergleich deckt jetzt auch Fehlerfälle von KI und Protokoll ab: `ki.fragen` und `regeln.helfen` ohne Schlüssel oder bei gesperrter Kasse, andere Methoden, falsche `Content-Length`, genau 131072 und 131073 Bytes, Byte-Order-Mark, ungültiges UTF-8 und doppelte Schlüssel. Zu große Anfragen müssen auf beiden Seiten gleich beantwortet werden.
- Behoben: PUT, DELETE, OPTIONS, PATCH und andere Methoden bekommen wie in Python die HTML-Fehlerseite mit 501, ohne Sicherheitsköpfe. Inhalte mit Byte-Order-Mark, in UTF-16 oder UTF-32 werden wie in Python gelesen (`JsonLeser::lesen_anfrage`). Tests mit Gegenprobe in `tests::server` und über `Dice` in `tests::leser`.
- Bewusste Unterschiede bleiben und stehen in `TESTPLAN.md`: ungültige `Content-Length` (Rust 400, Python 413), abgebrochener Upload und einzelne Ersatzzeichen im JSON (Rust 400).

## 0.1.54 (2026-12-23)

- Behoben: Projektnamen, die als Liste oder Tafel eingegeben werden, werden jetzt wie bisher in Python-Form gespeichert, nicht mehr als JSON-Text.
- Tresor, Budget und Projektänderung verhalten sich in den Grenzfällen jetzt einheitlich, etwa bei Budgets um 10000 €, Reset-Tagen 28 und 29 und Teilungen bis zum Mindestbetrag von 1 $.
- Die Tresor-, Budget- und Projektwege sind insgesamt neu geordnet und wurden in der Breite angeglichen.

## 0.1.53 (2026-12-23)

- Die Schreibwege für Regeln (verbessern, übernehmen, verwerfen, speichern, auslagern, ordnen) verhalten sich auf dem Python- und dem Rust-Server jetzt gleich, auch bei veralteten, laufenden oder gescheiterten Vorschlägen.
- Momentaufnahmen, Roadmap, Chronik und KI-Aktionen (prüfen, reparieren) verhalten sich auf beiden Servern gleich, auch in den Fehlerfällen bei unbekanntem Projekt, falscher Art oder falschem Typ.
- Die Grenzen der Eingabelängen bei Regeltexten (ab 19, 20, 60000 und 60001 Zeichen) werden auf beiden Servern gleich behandelt.

## 0.1.52 (2026-12-23)

- Aufträge (geben, abbrechen, bauen, verwerfen) und Freigaben (entscheiden) verhalten sich jetzt im Python- und im Rust-Server gleich, inklusive Grenzfällen und Fehlerfällen.
- Die Schreibwege für Aufträge und Freigaben sind damit gegen beide Server abgesichert.
- Bekannte Abweichung: Der Rust-Server schwärzt im Tagebuch jeden Geheimwert, den er kennt, der Python-Server nicht in jedem Fall.
- Die übrigen Schreibwege (Regeln, Tresor, Projekt, Budget) sind noch nicht abgedeckt.

## Unveröffentlicht

- Der Vergleichstest prüft jetzt auch die Schreibwege von Tresor (`tresor.hineinlegen`), Kasse (`kasse.budget` für Projekt, Chat und Gesamtbudget) und Projektänderung (`projekt.aendern`), mit Grenzwerten (Tag 1 und 28, Budget 10000), Fehlerfällen und Dateiwirkung.
- Der Test prüft außerdem, dass kein Schlüsselwert im Protokoll, im Tagebuch oder in einer Antwort einer der beiden Seiten steht.
- Abweichung behoben: Ein Projektname, der als JSON-Liste oder -Tafel kommt, wird im Rust-Server wie in Python als `str()` gespeichert (`['abc']` statt `["abc"]`). Test in `tests::server` mit Gegenprobe.
- Der Vergleichstest prüft jetzt auch die Schreibwege der Aufträge und Freigaben (`auftrag.geben`, `auftrag.abbrechen`, `auftrag.bauen`, `auftrag.verwerfen`, `freigabe.entscheiden`) auf beiden Seiten, mit Briefen, Tagebuch und Fehlerfällen.
- Dabei fand er keine neue Abweichung im Verhalten der Wege. Rust schwärzt nur Werte im Tagebuch, die es vorher als Geheimnis kennt; Python kennt keine solche Liste.

## 0.1.51 (2026-12-23)

- Der Rust-Server schreibt beim Start „Zertifikat der Seite erneuert“ jetzt ins Tagebuch, wie der Python-Server.
- Dadurch erscheint der Eintrag auch in `/api/status` der Rust-Version.
- Bei den einfachen Schreibwegen (Anweisungen merken und löschen, KI neu) schreiben beide Server jetzt dieselben Dateien und Einträge.

## 0.1.50 (2026-12-23)

- Die Einstellungen liegen jetzt im Wurzelverzeichnis unter `etc/werft/einstellungen.json`, und `WERFT_WURZEL` bestimmt auch ihren Ort.
- `werft seite` liest die Einstellungen aus dieser Datei, mit Adresse 127.0.0.1 und Netz 127.0.0.0/8, sodass sie auf jedem Rechner gleich ausfallen.
- Repariert: Anfragen wie `POST //api/auftrag` mit doppeltem Schrägstrich werden jetzt wie bei Schrägstrich-Pfaden behandelt und nicht mehr mit 404 abgewiesen.
- Die Dokumentation erklärt, dass `WERFT_WURZEL` auch die Einstellungen betrifft.

## 0.1.49 (2026-12-21)

- Behoben: Patches aus `git diff` behalten jetzt ihre letzte Leerzeile und lassen sich mit `git apply` sauber anwenden.
- Geändert: Die Ausgabe von Git-Befehlen wird nicht mehr gekürzt, damit Patch-Dateien vollständig bleiben.
- Geändert: Die Fehlermeldung bei fehlgeschlagenen Git-Befehlen steht jetzt an einer einzigen Stelle.

## 0.1.48 (2026-12-21)

- Neue Anmeldeseite unter `/anmelden` mit Passkey. Nach der Einrichtung folgt die Anmeldung gleich.
- Eilmeldungen erscheinen als Benachrichtigung. In der Leiste links lassen sie sich ein- und ausschalten.
- Die Leiste links hat einen neuen Knopf „Abmelden“.
- Die App lässt sich installieren: Das Manifest ist vollständig und der Service Worker `/sw.js` wird ausgeliefert.

## 0.1.47 (2026-12-21)

- Neu: Grundlage für Web-Push-Eilmeldungen. Das VAPID-Schlüsselpaar wird bei der Einrichtung einmal angelegt und bleibt erhalten. Der Versand an Geräte folgt in einem späteren Schritt.
- Neu: Geräte können Push-Benachrichtigungen abonnieren und sich wieder abmelden, je Gerät ein Abo, höchstens 32 Geräte.
- Geänderte Abos, die die Push-Stelle als ungültig meldet, werden automatisch entfernt.
- Behoben: Absturz beim Erzeugen des öffentlichen Schlüssels aus einer leeren Eingabe.

## 0.1.46 (2026-12-21)

- Neu: Anmeldung per Passkey. Nach erfolgreicher Anmeldung bleibt man zwölf Stunden angemeldet und kann sich jederzeit abmelden.
- Neu: Alle Seiten und Schnittstellen verlangen eine gültige Sitzung. Ohne Anmeldung erreichbar bleiben nur Anmeldung, Registrierung und die öffentlichen Dateien der Seite.
- Neu: Zu viele Anmeldeversuche von einer Adresse werden für 15 Minuten gesperrt.
- Ändert: Ohne öffentliche Adresse ist keine Anmeldung möglich. Der Server antwortet dann mit 503 statt ungeschützt offen zu sein.

## 0.1.45 (2026-12-21)

- Neu: Passkeys werden jetzt sicher gespeichert. Die Ersteinrichtung läuft über einen Einmalcode, der 10 Minuten gilt und mit `werft passkey-code` im Terminal ausgegeben wird.
- Neu: Die Einstellung `rp_id` legt fest, für welche Domain Passkeys gelten. Fehlt sie oder passt sie nicht zur öffentlichen Adresse, antworten die Passkey-Routen mit 501.
- Neu: Der Code gilt nur für den ersten Passkey. Weitere Passkeys lassen sich nur mit gültiger Sitzung registrieren.
- Neu: Ein Registrierungsticket gilt 5 Minuten und nur einmal. Bricht die Registrierung ab, wird ein neuer Code benötigt.

## 0.1.44 (2026-12-21)

- Neu: Hinter einem Reverse Proxy erkennt der Server die echte Kundenadresse aus `X-Forwarded-For`. Der Kopf wird nur gewertet, wenn die Anfrage vom eingestellten Proxy kommt, sonst wird er ignoriert.
- Neu: Die Einstellungen `oeffentlich` (öffentliche Adresse, z. B. `https://werft.example`) und `proxy` (IP-Adresse des Proxys) sind freiwillig. Die öffentliche Adresse ist zusätzlich als erlaubte Herkunft zugelassen.
- Geändert: `APP_PROXY` erwartet jetzt die IP-Adresse des Proxys statt `1`, `true` oder `ja`. Bisher vertraute diese Einstellung jeder Gegenstelle.
- Geändert: Netzprüfung, Anmeldung und Protokoll nutzen die Kundenadresse. Das Protokoll nennt bei jeder Adress- und Herkunftsentscheidung Quelle und Grund.

## 0.1.43 (2026-12-21)

- Änderungen an Zustand und Stand werden jetzt gesperrt und frisch gelesen, sodass gleichzeitige Schreibvorgänge nichts mehr verlieren und gestrichene Einträge nicht zurückkehren.
- Hängende Einschätzungen und Prüfungen werden automatisch geheilt: Einschätzungen sofort, Prüfungen nach einer Stunde. Danach wird der Auftrag ohne Einschätzung freigegeben und gebaut.
- Eine unlesbare Projektliste wird nicht mehr überschrieben, und eine fehlgeschlagene Reparatur ohne Auftrag wird erneut aufgenommen.
- Die Konsolenkosten lassen sich über beliebig lange Zeiträume abfragen, da die Abfrage in Stücken von höchstens 30 Tagen erfolgt.

## 0.1.42 (2026-12-21)

- Berichte, Chronik, Patches, Nacharbeits- und KI-Aufträge sowie die Projekt-`CLAUDE.md` werden nur noch als gewöhnliche Dateien innerhalb ihres Ordners gelesen. Verweise (Links) nach außen werden abgewiesen.
- Schlüssel, auch crates.io-Schlüssel, werden im Protokoll, im Tagebuch, in Berichten und in PR-Beschreibungen durch „[geschwärzt]“ ersetzt. Die Zeilen bleiben dabei unverändert.
- Die Projekt-`CLAUDE.md` wird beim Veröffentlichen nicht mehr kopiert, sondern aus dem sicher gelesenen Inhalt geschrieben.
- Der Briefkasten überspringt Dateien mit Punkt am Anfang, die noch geschrieben werden.

## 0.1.41 (2026-12-21)

- Die KI-Kasse rechnet jetzt im eigenen Abrechnungszeitraum der Projektliste statt im Kalendermonat, etwa ab dem 17. um 10:19 Uhr. Das gilt für Schlüssel, Tages- und Wochengeld, Wochenstart und die Übernahme alter Kassen.
- Aufträge werden nach der Einschätzung sofort ohne Rückfrage gebaut, auch wenn die Einschätzung scheitert. Änderungen an den Regeln aus der Einschätzung werden übernommen.
- Die Roadmap wird nach einer Veröffentlichung nur noch beim letzten Teil eines Auftrags neu eingeschätzt.
- Die Abschlussmeldung nennt Abschnitt, Titel und Endziel und sagt, ob das Endziel erreicht ist.

## 0.1.40 (2026-12-21)

- Der Server-Bereich (von `Admin` bis `TlsListener`) liegt jetzt in der eigenen Datei `src/server.rs`. `src/main.rs` enthält nur noch Schaltzentrale und Start.
- Das Verhalten der Anwendung bleibt unverändert.
- Die Aufteilung macht künftige Änderungen am Server übersichtlicher.

## 0.1.39 (2026-12-21)

- Die Fach-Tests sind von `src/main.rs` nach `src/fach.rs` umgezogen und heißen jetzt `fach::tests::fach`.
- `src/main.rs` enthält nur noch die Server-Tests.

## 0.1.38 (2026-12-21)

- Die Fachlogik (von `Projekt` bis `Ampel`) liegt jetzt in der eigenen Datei `src/fach.rs`, damit der Code übersichtlicher ist.
- Das Verhalten der Anwendung bleibt unverändert.

## Fach-Bereich ausgelagert (2026-12-21)

- Der Fach-Bereich (alle `Domain`-Klassen von Projekt bis Ampel) liegt jetzt in einer eigenen Datei `src/fach.rs`.
- Das Verhalten bleibt unverändert: keine neue Logik, nichts umbenannt, nur `mod`, `use` und `pub(crate)`. Die Tests `tests::fach` sind danach als `fach::tests::fach` nach `src/fach.rs` umgezogen (153 Tests, Filter `tests::fach::` unverändert), alle 380 Tests laufen mit unveränderter Zahl je Bereich.

## Korrektur ohne neue Fassung (2026-12-21)

- Veröffentlichen scheiterte mit „corrupt patch“, sobald ein Vorschlag auf eine leere Kontextzeile endete: Die Werft kürzte die Ausgabe von `git diff` mit `strip()`. Die Patches werden jetzt unverkürzt geschrieben (`Git.flicken`), ein Test mit Gegenprobe hält das fest.
- Folge des Fehlers war, dass fertige grüne Teile immer wieder neu gebaut wurden, bis hinauf zu teuren Modellen.

## 0.1.37 (2026-12-20)

- Der Speicher-Bereich (Datenbank bis Kostenbuch) liegt jetzt in einer eigenen Datei `src/speicher.rs`.
- Das Verhalten bleibt unverändert: Es wurde keine Logik geändert und nichts umbenannt.
- Die öffentliche Schnittstelle ist gleich geblieben, daher sind keine Anpassungen für Nutzer nötig.

## 0.1.36 (2026-12-20)

- Der Leser-Bereich (TOML-Leser, Benutzerdatenbank, Fassung, Änderung, Eintrag und Archiv) liegt jetzt in einer eigenen Datei `src/leser.rs`.
- Das Verhalten und die öffentliche Schnittstelle bleiben unverändert; geändert hat sich nur der Aufbau des Quelltexts.

## 0.1.35 (2026-12-20)

- Der Code ist neu geordnet: Die Grundlage (Grundtypen und Schichten) liegt jetzt in `src/fundament.rs` statt in `main.rs`.
- Das Verhalten bleibt unverändert, es gibt keine neuen Funktionen und keine Änderungen an der Bedienung.
- Die Zeilenaufteilung läuft jetzt über `Zeilenvergleich`, sodass die Abhängigkeiten nur noch von unten nach oben zeigen.

## Korrektur ohne neue Fassung (2026-12-20)

- Behoben: Eine hängende Projektprüfung blockierte die Werft seit dem 18.12. in jedem Lauf 6 Stunden lang (RuAnim, Miri). Danach begann sofort der nächste Lauf, und es kam keine Meldung. Jetzt wird eine Prüfung nach Ablauf der Zeit mit dem ganzen Prozessbaum beendet, auch mit Unterprozessen in eigener Sitzung (`Befehl.begrenzt`, auch für die Nachprüfung der KI). Die letzte Ausgabe bleibt erhalten, eine Eilmeldung „Werft steht“ geht raus, und die nächste Prüfung beginnt frühestens nach dem Takt.
- Behoben: Die Bau-KI durfte `node` und `pnpm` nicht ausführen, obwohl die Sprachtafel den Wächter `node tests/ordnung.test.mjs` vorschreibt. Der Auftrag „Fundament aus main.rs herauslösen“ stand deshalb seit dem 18.12. bei Versuch 3.
- Behoben: Claude Code für die KI wurde einmal eingerichtet und nie wieder aufgefrischt (auf dem Tower seit 08.12. Fassung 2.1.339). Jetzt frischt die Werft es bei jeder eigenen Aktualisierung auf, sobald die Kopie älter als 7 Tage ist. Ersetzt wird erst, wenn die neue Fassung startet; scheitert das, bleibt die alte.
- Regressionstests mit Gegenprobe in `tests/strecke_test.py`.

## 0.1.34 (2026-12-18)

- Neu: Gespräch, Regelhilfe und Tresor sind als Befehle nutzbar, etwa zum Fragen stellen, Regeln nachschlagen und Dinge im Tresor ablegen.
- Neu: Projekte lassen sich anlegen, entfernen, prüfen und ändern.
- Neu: Die Kasse hat eine Budgetfunktion.
- Geändert: Die Rust-Serverversion bietet jetzt alle Routen der Python-Version.

## 0.1.33 (2026-12-17)

- Schreibende Anfragen werden jetzt auf Herkunft, Inhaltstyp, Größe und Lesbarkeit geprüft. Ungültige Anfragen werden mit einer klaren Fehlermeldung abgelehnt.
- Die 18 Befehle ohne KI-Aufruf sind auf dem Rust-Server angeschlossen und verhalten sich wie zuvor: Briefe, Briefkästen und Tagebuchzeilen werden gleich geschrieben.
- Unbekannte Pfade antworten jetzt mit 404. Funktionen, die noch nicht verfügbar sind (Chat, Regelhelfer, Tresor, Projekt, Budget), antworten mit 501.
- Schreibfehler werden als 500 im einheitlichen Fehlerformat gemeldet. Die README beschreibt den neuen Stand.

## 0.1.32 (2026-12-17)

- Neu auf der Rust-Seite: `GET /api/live` liefert Änderungen am Stand sofort als Server-Sent Events, solange eine Verbindung offen ist.
- Der Kanal nimmt höchstens 16 gleichzeitige Verbindungen an. Weitere Anfragen erhalten `503 busy`.
- Alle 20 Sekunden ohne Änderung sendet der Kanal ein Lebenszeichen, damit offene Verbindungen bestehen bleiben.
- Der Kanal wird nicht zwischengespeichert und trägt dieselben Sicherheits-Header wie die übrigen Antworten.

## Live-Kanal und Puls in der Rust-Seite (2026-12-17)

- Neu: `GET /api/live` als Server-Sent-Events-Strom. Die Klasse `Puls` (Schnittstelle) misst alle 2 Sekunden den Fingerabdruck des Status, nur solange jemand zuhört, und lässt höchstens 16 Hörer zu; der 17. bekommt 503 `busy`. Herzschlag `: puls` nach 20 Sekunden ohne Änderung, ein abgebrochener Hörer wird abgemeldet.
- Abhängigkeit: `futures-util` (ohne Zusatzmerkmale, schon in `Cargo.lock`) für den Strom des Antwortkörpers.
- Tests: Puls mit Messattrappe in `tests::server`; `tests/vergleich.test.mjs` vergleicht Köpfe, erste Ereignisse, 16 Hörer und den 503 beider Seiten.

## Fehlerjagd Python-Werft und Seite (2026-12-10)

- Sicherheit: Freigabe und Seite lesen Berichte und die CLAUDE.md eines Repos nur ohne Symlink und nur unterhalb des erwarteten Ordners; Schlüssel werden in Tagebuch und PR-Text geschwärzt; Lesezugriffe der Seite nur aus dem eigenen Netz; `.github`-Schutz prüft die tatsächlich geänderten Pfade.
- Behoben: Absturz beim Übernehmen eines Regel-Vorschlags (`regelwerk` ist eine Eigenschaft); ein Fehler in einem Brief stoppt die anderen nicht mehr.
- Behoben: hängende Zustände. „prüft“ und „eingeschätzt“ werden nach Unterbrechung ohne Rückfrage gebaut; „läuft“ beim Veröffentlichen wird nach 3 Stunden nachgeholt, ohne den Teil neu zu bauen; nach dem Merge wird nur noch Veröffentlichen wiederholt.
- Behoben: Bauschleife ohne Kosten (fehlendes `claude`, ungültiger Schlüssel, volle Platte) pausiert jetzt statt endlos neu zu versuchen; Abbrechen wirkt schon vor dem nächsten Bauversuch.
- Behoben: Freigabe meldet bei GitHub-Fehlern keinen falschen Fehlschlag mehr, wenn der PR schon offen ist; gescheiterte Reparatur ohne Auftrag wird beim nächsten Lauf wieder versucht.
- Behoben: Zustand und Stand werden unter Sperre frisch gelesen geändert; halbe Brief-Dateien werden nicht mehr gelesen; unlesbare Projektliste wird nicht überschrieben.
- Behoben: gescheiterte Momentaufnahme und Roadmap laufen erst bei neuem Stand wieder; Fehlerspur ohne Hashes und Zeiten; Console rechnet im Abrechnungszeitraum.
- Seite: Regel-Knöpfe werden spätestens nach 10 Minuten wieder frei; Anfragen verschiedener Projekte brechen sich nicht mehr gegenseitig ab.

## 0.1.31 (2026-12-10)

- Der Status liefert jetzt alle Bereiche: Fassung, Tagebuch, Gespräch, KI-Verlauf, Tresor mit Console-Schlüsseln und Besitzern, Gesamtwerte und Anweisungen.
- Neu ist die Abfrage einzelner Berichte über `/api/bericht/<name>`. Unbekannte Berichte melden „Diesen Bericht gibt es nicht.“
- Der Abrechnungszeitraum richtet sich nach Reset-Tag und Uhrzeit aus der Projektliste, auch über die Zeitumstellung hinweg.
- Zeilenenden in Berichten werden einheitlich umgewandelt.

## 0.1.30 (2026-12-09)

- Behoben: Beispieldaten für die Lage (Statusdatei, Projektregeln und Berichte) fehlten im Repository, weil `.gitignore` sie ausschloss. Sie werden jetzt mitgeführt.
- Die Statusausgabe liefert die Lage mit Köpfen; ohne Lage bleibt die bisherige 404-Antwort.

## 0.1.29 (2026-12-09)

- Neu: Die Rust-Version des Servers beantwortet `GET /api/status` mit der Lage. Aufbau und Zahlenformate entsprechen der Python-Version.
- Behoben: Das Feld `woche` der KI-Kasse wird jetzt als ganze Zahl ausgegeben, nicht als Kommazahl.
- Behoben: Der Wert `zeit` der crates.io-Einträge in der Lage ist korrigiert.
- Hinweis: Die Rust-Version liefert in `/api/status` bisher nur die Lage. Die übrigen Teile folgen noch.

## 0.1.28 (2026-12-09)

- Neu: Das Kostenbuch gibt es jetzt auch in Rust. Es liest dieselben Dateien wie bisher und liefert Gesamt- und Projektberichte sowie Hochrechnungen je Projekt und Auftrag.
- Kaputte Zeilen, ungültige Zeichen und unlesbare Dateien werden übersprungen, statt das Programm zum Absturz zu bringen.
- Geändert: Summen werden immer als Kommazahl ausgegeben, etwa `3.0` statt `3`. Zeitangaben, die keine Zahl sind, zählen als 0.
- Noch nicht enthalten: Buchungen schreiben.

## Unveröffentlicht

- Die Seite in Rust liefert `GET /api/status` vollständig wie Python: zusätzlich `fassung`, `tagebuch`, `gespraech`, `ki.verlauf`, `tresor` (mit Console-Schlüsseln und Besitzern), `gesamt` (Console-Stand, Modellanteile, Kostenbuch, Abrechnungszeitraum) und `anweisungen`. Neu ist `GET /api/bericht/<name>` mit 404, wenn der Ordner fehlt. Neu in Rust: `Projektliste.abrechnung`, `KiKasse.zeitraum` (Reset-Tag und Uhrzeit, Zeitumstellung wie Python) und `Modelltafel::QUOTEN`. Tests: `tests::server` gegen von Python erzeugte Beispiele mit Gegenprobe für verdorbene Dateien, `tests/vergleich.test.mjs` vergleicht den ganzen Status und vorhandene wie fehlende Berichte. Die Prüfstatusdatei des Beispielprojekts kommt in den Tests aus `tests/beispiele/lage/projekt-status.json`, weil `target/`-Ordner in Arbeitskopien weggeräumt werden. Python läuft unverändert weiter.
- Die Seite in Rust beantwortet `GET /api/status` mit der Lage (`Lage`, Schicht Schnittstelle): Tower-Zahlen und Dienste, je Projekt Einrichtung mit crates.io, Kasse, Hochrechnung, Kostenbuch, Ergebnis, Prüfungen, Auftrag, Regeln, Momentaufnahme, Roadmap, Sprache, Veröffentlichung, Vorschau, Gründung, Erledigtes und Warteschlange, dazu Freigaben und der KI-Block, mit Schlüsselreihenfolge und Zahlenformat wie `json.dumps(ensure_ascii=False)`. Neue Umgebungsvariable `WERFT_WURZEL` (nur für Tests). Tests: `tests::server` gegen ein von Python erzeugtes Beispiel (`tests/beispiele/lage`), `tests/vergleich.test.mjs` vergleicht beide Seiten. Python läuft unverändert weiter.
- Behoben: `KiKasse.lage` liefert `woche` wie Python als `0` (Ganzzahl), wenn in der Woche kein Tag gebucht ist; der Test erwartet das Python-Format jetzt ohne Umschreiben.
- Das Kostenbuch gibt es jetzt auch in Rust (`Kostenbuch`, Schicht Speicher). Es liest dieselben Dateien wie Python, merkt sich jede Datei, bis sich Größe oder Zeit ändern, und rechnet `bericht` (gesamt und je Projekt) und `hochrechnung` (je Projekt und Auftrag) mit denselben Zahlen wie Python. Kaputte oder fremde Zeilen werden übersprungen, nie ein Absturz. Python läuft unverändert weiter.

## 0.1.27 (2026-12-09)

- `werft seite` nimmt Verbindungen nur noch verschlüsselt über TLS 1.2 oder 1.3 an. Klartextverbindungen werden abgewiesen.
- Die Seite erzeugt ihre eigene Zertifizierungsstelle und ihr Serverzertifikat, erneuert das Zertifikat 30 Tage vor Ablauf und lädt es ohne Neustart nach. Ein fehlerhaftes neues Zertifikat ersetzt das laufende nie.
- Mit der neuen Umgebungsvariable `WERFT_TLS` legst du den Ordner für die Zertifikate fest. Ohne sie gilt `/srv/seite/tls`.
- Gescheiterte und stumme Handschläge werden mit Adresse und Dauer protokolliert und verworfen, ohne die Seite zu stören.

## 0.1.26 (2026-12-09)

- Neu: Der Befehl `werft seite` liefert die Webseite aus, standardmäßig auf Port 443. Über `WERFT_PORT` lässt sich der Port ändern.
- Neu: Die Seite sendet alle Sicherheitsköpfe, passende Cache-Angaben und beantwortet HEAD-Anfragen.
- Neu: Unbekannte API-Pfade antworten mit 404, interne Fehler mit 500, jeweils im einheitlichen Fehlerformat. Der Server läuft nach einem Fehler weiter.
- Neu: Jede Anfrage wird mit Adresse, Methode, Pfad, Status und Dauer im Journal protokolliert.

## 0.1.25 (2026-12-09)

- Die KI-Auftragsdateien (Auftrag, Warteschlange, Regel-Vorschlag, Verlauf) liegen jetzt als Beispiele bei und entsprechen dem aktuellen Python-Format.
- Der Ablauf von Auftrag über Einschätzung und Plan bis zum Bau ist durchgehend beschrieben: Jeder Teil geht zur Freigabe, und der Auftrag gilt als erledigt, sobald alle Teile freigegeben sind.
- Die Projektbeschreibung nennt jetzt auch den Befehl `werft nacharbeit`.

## 0.1.24 (2026-12-09)

- Neu: `werft lauf` führt Prüfen, Reparatur, Bauen und Nacharbeit in einem Durchgang aus, und `werft nacharbeit` startet die Nacharbeit gesondert.
- Ein laufender Durchgang sperrt das Projekt, ein zweiter Start endet sofort ohne Fehler. Je Projekt gilt ein Takt von 110 Minuten, nur ein ausdrücklicher Prüfwunsch umgeht ihn.
- Reparaturen sind nicht mehr auf 30 pro Tag begrenzt, sie werden nur noch gezählt.
- Vor einem geplanten Server-Neustart pausiert der laufende Auftrag 45 Minuten vorher, und ein Abbruch per SIGTERM hinterlässt ihn ebenfalls sauber pausiert.

## 0.1.23 (2026-12-09)

- Neu: Aufträge laufen jetzt über eine Warteschlange, die bis zu 20 Aufträge annimmt. Aufträge lassen sich freigeben, verwerfen und abbrechen.
- Neu: Der Lauf verschickt Regel-Briefe und meldet Vorfälle. Nur Meldungen mit hoher oder dringender Stufe gehen als Benachrichtigung hinaus, alle anderen stehen nur im Protokoll.
- Neu: Der Lauf kann hängengebliebene Vorgänge erkennen und heilen, Stillstände erfassen und Läufe mitsamt ihren Dateien entfernen.
- Geändert: Das Aufräumen entfernt jetzt auch alte Läufe und Dateien. Dabei werden Symlinks nicht mehr verfolgt.

## 0.1.22 (2026-12-09)

- Neu: Momentaufnahme, Chronist und Roadmap laufen jetzt vollständig in Rust und nutzen dieselben Prompts, Modelle, Grenzen und Dateien wie bisher.
- Neu: Die Momentaufnahme liest beim ersten Lauf alles und danach nur noch Neues.
- Neu: `ueberblick` und `kurz` liefern den Text, den `KiHilfe.mitgeben` anhängt.
- Geändert: Die Befehle `werft lauf`, `werft nacharbeit` und `werft console` folgen in einer späteren Version.

## 0.1.21 (2026-12-09)

- Neu: Gespräch mit der KI, das den Verlauf speichert und den letzten Bericht einbezieht.
- Neu: Regelhelfer beantwortet Fragen zu den Projektregeln und liefert passende Bausteine.
- Neu: Einschätzung prüft Aufträge auf Konflikte mit den Projektregeln und schlägt das Ergebnis vor, ohne Regeln oder Dateien zu ändern.
- Neu: Tagebuch und Bericht werden geschrieben, Fehler werden protokolliert, ohne dass die Anwendung abbricht.

## 0.1.20 (2026-12-09)

- Die KI-Hilfe läuft jetzt in Rust und bietet alle Aufträge: Sichten, Reparieren, Vorher, Nacharbeit, Planen, Bauen, Nochmal, Neu anfangen, Weitermachen und Regeln.
- Bauen, Planen und Helfen werten die Antworten wie bisher aus. Patch, Chronik und Bericht werden übernommen.
- Fehlerhafte Antworten führen jetzt zu einer verständlichen Meldung statt zum Abbruch.
- Start- und Dateifehler melden sich mit neu formulierten Texten.

## 0.1.19 (2026-12-09)

- Die KI-Hilfe ruft Claude jetzt wie die Python-Version auf: Die Ausgabe wird laufend gelesen, und der Verlauf (Start, Denken, Tun, Ende) wird in `strom.jsonl` festgehalten.
- Bei Überschreitung der Zeit- oder Rundengrenze werden jetzt alle Unterprozesse mit beendet, nicht nur der Hauptprozess.
- Die Kosten jedes KI-Aufrufs werden in der Kasse gebucht, auch wenn der Aufruf abgebrochen wird. Der Zugangsschlüssel landet nie im Protokoll.
- Meldet Anthropic das Nutzungslimit, pausiert die KI-Hilfe einen Tag und versucht es danach erneut. Fehlt ein Regelwerk, erscheint ein klarer Hinweis.

## 0.1.18 (2026-12-09)

- Neu: Eine Modelltafel legt fest, welches Claude-Modell für welche Aufgabe läuft: kleine Aufgaben mit Haiku, mittlere mit Sonnet, Bauen mit Opus. Unbekannte Aufgaben werden abgewiesen.
- Neu: Die KI-Anbindung ruft Claude Code auf und wertet Antwort, Kosten und Fehler aus. Runden- und Zeitlimit (45 Minuten) gelten. Jeder Aufruf wird mit Modell, Dauer und Kosten protokolliert, nie mit dem Schlüssel.
- Neu: Anweisungen und Warteschlange werden im bisherigen Format gespeichert, atomar und mit Sperrdatei. Die Warteschlange fasst höchstens 20 Einträge, eine Anweisung hat 3 bis 500 Zeichen, und es gibt höchstens 30 Anweisu
- Neu: `werft console` schreibt `console.json` mit dem Admin-Schlüssel aus dem Tresor. Ohne Schlüssel wird die Abfrage übersprungen.

## 0.1.17 (2026-12-09)

- Neu: `werft aktualisieren` übernimmt nur den neuesten Stand, prüft ihn und kehrt bei Problemen automatisch zur bisherigen Version zurück.
- Neu: `werft installieren` richtet den Server ein. Mit `--pruefen` läuft nur eine Vorabprüfung, die keine Datei ändert.
- Neu: Die Einrichtung liest Adresse, Netze, gesperrte Ordner und Versionen aus `/etc/werft/einstellungen.json`. Auf einem neuen Rechner erkennt sie die Netzeinstellungen selbst.
- Geändert: Pakete mit Verweisen werden abgelehnt, und die Aktualisierung spielt weiterhin das Python-Paket ein.

## 0.1.16 (2026-12-09)

- Neu: `werft freigabe` ist jetzt in Rust umgesetzt. Die Freigabe führt Vorschläge bis zur Veröffentlichung durch: Pull Request anlegen, GitHub-Checks auswerten, zusammenführen, mit `cargo publish` veröffentlichen und das 
- Version, Abhängigkeiten und `Cargo.lock` werden bei geändertem Paketinhalt automatisch angehoben, und ein Eintrag wird in `CHANGELOG.md` geschrieben. Änderungen unter `.github` werden vorab abgelehnt.
- Die Entscheidungen `freigeben`, `ablehnen`, `nochmal` und `verwerfen` werden verarbeitet; die Briefe `gruenden`, `entfernen` und `frage` bleiben vorerst der Python-Version vorbehalten.
- Noch offen: Eilmeldungen aufs Handy gibt es in der Rust-Fassung noch nicht; die Freigabe protokolliert sie nur.

## 0.1.15 (2026-12-09)

- Die Vorschau läuft jetzt in Rust: `werft vorschau` startet sie, und `werft zeigen` öffnet eine laufende Vorschau.
- Statische Seiten werden in der Vorschau mit `python3 -m http.server` ausgeliefert.
- Beim Zurücksetzen auf die alte Fassung zeigen Art und Programm im Stand wieder auf die alte Fassung.
- Ein Fehler beim Entfernen einer Vorschau bricht das Aufräumen der übrigen nicht mehr ab, und Kennungen mit Zeilenende werden abgelehnt.

## 0.1.14 (2026-12-09)

- Neu: `werft startpaket` kopiert das Startpaket in ein Projekt, ohne die WEG-Muster, mit korrekten Dateirechten und erhaltenen Zeitstempeln.
- Neu: Das Startpaket trägt den Vorspann in `CLAUDE.md` und die Regeln in `settings.json` ein.
- Geändert: Verweise (Symlinks) werden beim Kopieren nicht mehr übernommen, damit keine Dateien von außerhalb ins Paket gelangen.
- Neu: Kostenabfrage und Systemwerte sind in Rust umgesetzt, aber noch ohne Befehl.

## 0.1.13 (2026-12-09)

- Tresor in Rust ist neu: Mit `werft tresor` lagerst du Schlüssel sicher ein, und `werft tresor-bestand` zeigt, was im Tresor liegt.
- Der Tresor prüft Schlüssel vor dem Einlagern bei GitHub und Anthropic, und Schlüssel landen nie im Protokoll.
- Das Ausgabeformat ist unverändert zur bisherigen Python-Version, und die Dateien bleiben kompatibel.
- Ein Schlüssel mit Zeilenende am Ende wird wie in Python übernommen, und ein Schlüssel, der kein Text ist, wird jetzt abgelehnt.

## 0.1.12 (2026-12-09)

- Neu: `werft standard` führt die Standardprüfung je Sprache aus, hält eine Zeitgrenze ein und schreibt Protokolle sowie die Statusdatei `status.json`.
- Neu: Das Projektmodell ist in Rust umgesetzt. Es liest Titel, Budget, Befehl, Prüfungen und Repo aus der Projektliste, dazu die Pakete aus `Cargo.toml` inklusive Workspace-Mitgliedern.
- Neu: Projekte können Regeln lesen, einspielen und sichern.
- Geändert: Alle Unterbefehle von `werft` laufen über ein gemeinsames Befehlsregister und werden protokolliert.

## Unveröffentlicht

- Neu in Rust: `Vorschau` mit `werft vorschau` und `werft zeigen`: Einheit `werft-vorschau@.service` und Standdatei `/srv/vorschau/werft/stand.json` Byte für Byte wie Python, Portwahl 9001 bis 9020, Bauen als `vorschau` über `systemd-run` mit Zeitgrenze, Warten auf Antwort über `Anfrage`, Einspielen mit Rückfall auf den alten Stand, Entfernen. Abweichungen von Python: Beim Rückfall zeigen `art` und `programm` im Stand wieder auf die alte Fassung (Python ließ dort die neue stehen); eine Kennung mit Zeilenende am Ende wird abgelehnt; ein Fehler beim Entfernen bricht die übrigen Briefe nicht mehr ab; ohne schreibbare Einheit bleiben die Briefe liegen (Rückgabe 1). Statische Seiten startet `werft zeigen` mit `python3 -m http.server`.
- `Gesuch` erlaubt zusätzlich genau `http://127.0.0.1:<Port>/…` (für die Antwortprüfung der Vorschau). Alle anderen Adressen brauchen weiter `https://`; die Gegenproben (fremder Rechner, Benutzerteil mit `@`, Port 0 und über 65535) stehen im Test.
- `Befehl::ersetzen` ersetzt den laufenden Prozess (für `werft zeigen`, wie `os.execvpe`), ohne `unsafe`.
- Neu in Rust: `Console` fragt die Kosten bei Anthropic seitenweise ab, summiert nach Schlüssel, Modell und Arbeitsbereich, rechnet die Monatsgrenzen nach Berliner Zeit (`Uhr::mitternacht`, `Uhr::utc_text`) und schreibt `console.json` Byte für Byte wie Python. Fehlt bei weiteren Seiten `next_page` oder `last_id`, endet die Abfrage mit Fehler statt in einer Endlosschleife.
- Neu in Rust: `Startpaket` und der Unterbefehl `werft startpaket`: kopiert ohne die WEG-Muster, ersetzt die Herkunftspfade, setzt die Rechte, tauscht den Ordner aus und schreibt TOWER-Vorspann und Riegel (`settings.json` Byte für Byte wie Python). Verweise im Paket werden nicht kopiert (Python folgte ihnen). Die root-Prüfung liest die effektive Benutzerkennung aus `/proc/self/status`, ohne `unsafe`.
- Neu in Rust: `Tower` liest Speicher, Platten (über `df`), Temperatur, Dienste (feste Liste plus `dienste` aus den Einstellungen), Arbeit und nächsten Lauf. Kaputte Eingaben führen zu Fehlern statt zu Abstürzen.
- `Befehl::roh` liefert die Ausgabe auch bei Rückgabewert ungleich 0 (für `systemctl is-active`), mit demselben Protokoll wie `Befehl::ausfuehren`.
- Neu in Rust: `Projekt` (Eintrag der Projektliste, Regelwerk lesen, einspielen und sichern, Pakete aus `Cargo.toml` mit Workspace-Mitgliedern über einen eigenen TOML-Leser) und `Standardpruefung` (Schritte je Sprache, Zeitgrenze, Logs, `target/strecke/status.json` wie Python).
- Neuer Unterbefehl `werft standard`. Alle Unterbefehle laufen über das Befehlsregister `werft.<verb>` und werden mit Ort, Dauer und Ergebnis protokolliert.
- Neuer Prüfbereich `fach` in `TESTPLAN.md` und `pruefen.py`.
- Regression behoben: Protokoll-Tests fingen Einträge bei parallelen Tests nicht immer auf (zwischengespeichertes Interesse von `tracing` bei bereichsweisem Abonnenten). Die Mitschrift nutzt jetzt einen globalen Testabonnenten mit Puffer je Faden.

## Betrieb der Python-Werft (2026-12-09, außerhalb der Versionen)

- Selbstheilung: Die Freigabe nimmt wartende Pull Requests nach einem Neustart wieder auf (`freigabe.timer` nach dem Start und alle 30 Minuten). Der Prüflauf startet 5 Minuten nach dem Booten. Ein hängender Vorschlag wird nach einer Stunde nachgeholt oder neu geschickt. Ein halb umgeschaltetes Programm wird beim Start wiederhergestellt.
- Neustarts und Updates sind Sache des Servers: Die Werft merkt das Beenden durch den Server und einen geplanten Neustart, pausiert sauber und macht danach weiter. Die Seite zeigt geplante und ausstehende Neustarts.
- Die Warteschlange liegt in einer eigenen Datei mit Sperre. Der Zustand wird vor jedem Schreiben frisch gelesen, damit keine Änderung eines anderen Prozesses verloren geht.
- Ohne Regelwerk arbeitet keine KI an einem Projekt. Fehlt es, übernimmt die Werft die CLAUDE.md der Arbeitskopie oder pausiert den Auftrag mit Hinweis.
- Jede Fassung der Werft selbst bekommt Tag und GitHub-Release.
- Seite: Echtzeit-Anzeige in der Auftrag-Karte mit Fortschritt, letztem KI-Schritt und ungefährer Fertigzeit. Live-Updates ändern nur die geänderten Stellen, Scrollstand und Layout bleiben. Eine neue Fassung der Seite wird von selbst übernommen.
- Rohprotokoll jeder KI-Sitzung (`strom.jsonl`): jedes Ereignis vollständig mit Zeitstempel.

## 0.1.11 (2026-12-09)

- Neu: Das Programm kann GitHub und crates.io jetzt direkt über eine gesicherte HTTPS-Verbindung abfragen.
- crates.io-Abfragen liefern Version, Downloads und Zeitpunkt eines Pakets und werden zehn Minuten zwischengespeichert.
- Anfragen an GitHub senden den Zugangsschlüssel nur bei vorhandener Anmeldung. Fehler nennen Statuscode und Textausschnitt, Zugangsdaten werden nie protokolliert.
- Neue Abhängigkeit: `ureq` 3.6.0 mit rustls, ohne Systembibliotheken.

## 0.1.10 (2026-12-09)

- Das Protokoll schreibt jetzt über journald, ohne journald nach stderr. Meldungen von `werft einstellungen` und `werft briefe` erscheinen dort statt in der Konsole.
- Schlüssel, Tokens und Passwörter werden im Protokoll automatisch als `***` geschwärzt.
- Befehle und Git-Abrufe haben eine Zeitgrenze (Standard 600 Sekunden) und melden Fehler mit den letzten Ausgabezeilen. Das Git-Token wird nur über die Umgebung übergeben, nie in Argumenten oder im Protokoll.
- Umlaute und Leerzeichen bleiben im Protokoll erhalten. Prozesse ohne Eingabe erhalten keine Standardeingabe mehr und können deshalb nicht hängen bleiben.

## 0.1.9 (2026-12-09)

- Die Kasse ist jetzt auch in Rust umgesetzt und nutzt dieselben Dateien wie die Python-Fassung.
- Gesamt-, Monats-, Tages- und Wochenbudget sowie das Limit von 30 Reparaturen je Tag gelten unverändert, mit denselben Meldungen.
- Der Monat richtet sich nach Berliner Zeit, auch beim Wechsel der Sommerzeit.
- Beschädigte Kassendateien werden als leere Kasse gelesen, und ein fehlerhaftes Konto wird beim nächsten Buchen repariert.

## 0.1.8 (2026-12-09)

- Die Projektliste ist jetzt auch in Rust verfügbar. Sie hat denselben Startwert und dieselben Schreibwege wie die Python-Version.
- Neue Projekte werden vor dem Anlegen gegen alle acht Regeln geprüft. Verletzt eine Eingabe eine Regel, wird nichts gespeichert.
- Die Projektdatei wird atomar geschrieben und erhält die Rechte 0644.
- Rust lehnt einige Eingaben strenger ab als Python, etwa Repo-Namen mit Zeilenumbruch am Ende, Ideen ohne Text und Budgets mit arabischen Ziffern.

## 0.1.7 (2026-12-09)

- Der Briefkasten läuft jetzt in Rust: Briefe werden vollständig geschrieben, bevor sie erscheinen, und ein bestehender Brief wird nie überschrieben.
- `werft briefe <ordner>` zeigt je Brief den Dateinamen und den Inhalt als JSON. Ein leerer Ordner meldet „Keine Briefe“.
- Unlesbare oder fehlerhafte Briefe werden mit Grund angezeigt, statt still übergangen zu werden.

## 0.1.6 (2026-12-09)

- Neu in Rust: Der Zustand merkt sich Projekte (lesen, setzen, streichen) in `zustand.json`. Ist die Datei kaputt oder fehlt sie, startet er leer.
- Neu in Rust: Das Tagebuch schreibt Einträge mit Zeit, Art, Projekt und Text. Lange Texte werden auf 4000 Zeichen gekürzt, ohne Zeichen zu zerschneiden.
- Kaputte oder fehlende Zeilen im Tagebuch werden beim Lesen übersprungen. Die Ausgabe ist nach Zeit sortiert und lässt sich nach Art filtern.

## 0.1.5 (2026-12-09)

- Neu: Die Einstellungen werden aus `/etc/werft/einstellungen.json` gelesen. Fehlende Schlüssel werden mit Standardwerten ergänzt, und bei doppelten Schlüsseln gilt der letzte Wert.
- Neu: Der Befehl `werft einstellungen [Datei]` zeigt die geladenen Einstellungen als JSON an.
- Neu: Die Netzprüfung unterstützt IPv4, IPv6, CIDR-Netze, Netzmasken und Bereichs-IDs. IPv4-Adressen und IPv6-Netze werden nie miteinander verglichen.
- Ungültige Einstellungen wie falsches JSON, ungültiges UTF-8 oder eine ungültige Adresse oder Netze führen zu den vollständigen Standardwerten. Der Grund steht im Protokoll.

## 0.1.4 (2026-12-09)

- Neu: Die Dateien der Werft werden jetzt exakt so geschrieben, wie Python `json.dumps` es tut, einschließlich Einzug, Trennzeichen und Zahlenformat.
- Neu: Dateien werden sicher gespeichert: erst in eine Temporärdatei, dann auf die Festplatte geschrieben und zuletzt übernommen, sodass bei einem Absturz keine halb geschriebene Datei bleibt.
- Neu: Das Tagebuch kann neue Einträge anhängen, und JSON-Dateien werden wie bei Python `json.loads` gelesen, auch bei doppelten Schlüsseln.
- Repariert: Bei Gleitkommazahlen mit 17 Stellen wurde manchmal eine falsche letzte Ziffer geschrieben. Jetzt wird genau gerundet.

## 0.1.3 (2026-12-09)

- Neu: Die Uhrzeit wird als `dd.mm. HH:MM` in Berliner Zeit angezeigt, einschließlich Sommerzeit. Dauern wechseln ab 2 Minuten, 2 Stunden und 2 Tagen die Einheit.
- Neu: Ungültige Zeitwerte zeigen „–“ statt eines Fehlers.
- Neu: Die Pfade für Einstellungen und Programmordner sind zentral festgelegt. `HOME` und `WERFT_PORT` werden übernommen, ein ungültiger Port wird mit einer verständlichen Meldung abgewiesen.

## 0.1.2 (2026-12-09)

- Neu: Testplan (`TESTPLAN.md`) mit den Bereichen Form, Fundament, Speicher, Leser, Server und Ordnung, festen Befehlen, Auslösern und Laufzeitbudgets für `quick`, `nightly` und `full`.
- Neu: Teststeuerung `pruefen.py` wählt nur die Bereiche, deren Eingaben sich geändert haben, und verhindert parallele Testläufe.
- Neu: Der Laufstatus liegt in `pruefstand/laufstatus.json` und ist über `.gitignore` von Git ausgeschlossen.
- Neu: Die Befehlsnamen in Rust werden jetzt durch Tests auf das Schema `bereich.verb` geprüft.

## Unveröffentlicht

- Teststeuerung nach RUST-TESTSTEUERUNG: `TESTPLAN.md` mit den Bereichen Form, Fundament, Speicher, Leser, Server und Ordnung, Steuerskript `pruefen.py` (quick, nightly, full, Trockenlauf, Selbsttest) mit Eingabe-Abdrücken, atomarem Laufstatus und Sperrdatei unter `pruefstand/`.
- Erste Rust-Tests (`tests::fundament`): Befehlsnamen nach `bereich.verb` und Regeln von `Command`.
- Umbau nach Rust, Teil 2 (Fundament): `Ort` (alle festen Pfade von `strecke.py` unter `/srv`, `/opt`, `/etc/werft`, dazu `HOME` und `WERFT_PORT` aus der Umgebung, Tagebuch und Kasse je Heim), `Uhr` (`text` als `dd.mm. HH:MM` in Europe/Berlin mit eigener Sommerzeitregel, `dauer` mit den Grenzen 120 s, 7200 s, 172800 s) und der Test-Zufallsgenerator `Dice` (SplitMix64, `seed`/`rounds` mit `WERFT_FUZZ_SEED` und `WERFT_FUZZ_ROUNDS`). Tests gegen Python-Werte, jede Grenze von `dauer`, Sommerzeitwechsel 1981 bis 2400, Kalender-Rundreise.
- Umbau nach Rust, Teil 3 (JSON wie Python): `JsonWert`, `JsonLeser` und `JsonSchreiber` im Fundament. Der Schreiber erzeugt genau die Ausgabe von Pythons `json.dumps` in den drei Formen der Werft: `DATEI` (`ensure_ascii=False, indent=1`), `ZEILE` (`ensure_ascii=False`, Trenner `", "` und `": "`, für Tagebuch und Briefe) und `KASSE` (`indent=1` mit `ensure_ascii`, wie `KiKasse`). Kommazahlen wie Pythons `repr` (auch `1e+16`, `1e-05`, `NaN`, `Infinity`), Ganzzahlen beliebig lang, Reihenfolge der Schlüssel bleibt erhalten. `ablegen` schreibt atomar (Temporärdatei, `fsync`, `rename`), `anhaengen` hängt eine Zeile an. Der Leser liest wie Pythons `json.loads` (doppelte Schlüssel: letzter Wert an erster Stelle, über 4300 Ziffern abgewiesen), begrenzt die Tiefe auf 500 und gerät nie in Panik.
- Beispieldateien im Python-Format unter `tests/beispiele` (Zustand, Tagebuch, Brief, Projektliste, KI-Kasse, Einstellungen), mit Python erzeugt. Rundreise-Tests vergleichen Byte für Byte; Eigenschaftstests über `Dice` mit zufälligen und kaputten Eingaben.
- Behoben (vor Veröffentlichung): Bei Kommazahlen mit 17 Stellen wählte Rusts kürzeste Darstellung manchmal eine andere letzte Ziffer als Python (`1389643024797295.3` statt `.2`). Jetzt gilt die genau gerundete Fassung; Abgleich mit 200 000 Zufallswerten aus Python, Regressionstest mit Gegenprobe.
- Die Teststeuerung zählt `tests/beispiele/` statt `tests/daten/` zu den Rust-Eingaben.
- Umbau nach Rust, Teil 4 (Einstellungen): `Einstellungen` im Fundament liest `/etc/werft/einstellungen.json` (Pfad für Tests einstellbar), mischt wie Python über dieselben Standardwerte (Reihenfolge der Schlüssel wie `{**STANDARD, **gelesen}`) und prüft zwei `RULES`: Die Adresse ist eine IP-Adresse, die Netze sind eine nicht leere Liste gültiger Netze. Bei Verstoß, Lesefehler, kaputtem UTF-8 oder JSON, BOM oder Nicht-Tafel gilt vollständig der Standard; das zentrale Protokoll meldet den Grund. `im_netz` und die neue Klasse `Netz` rechnen IPv4 und IPv6 mit CIDR selbst, ohne neues Paket, genau wie Pythons `ipaddress` (Netzmaske und Hostmaske als Präfix, `strict=False`, Bereichs-ID `%…`, IPv4-Schwanz, `::`, keine führenden Nullen, IPv4 nie in IPv6). Abgleich mit 400 000 Zufallseingaben gegen Python 3.14 ohne Abweichung.
- Neuer Unterbefehl `werft einstellungen [Datei]`: gibt die gelesenen Einstellungen als JSON im Dateiformat der Werft aus.
- Tests: feste Tabelle mit Python-Werten für Adressen und Netze, Netzgrenzen (erste und letzte Adresse, Nachbarn), Mischen und vollständiges Zurückfallen, Befehl gegen die Beispieldatei Byte für Byte; Eigenschaftstests über `Dice` mit erzeugten Adressen und Netzen sowie zufälligen und verstümmelten Einstellungsdateien.
- Umbau nach Rust, Teil 5 (Zustand und Tagebuch): erste Speicher-Typen unter `Storage`. `Zustand` liest `/srv/pruef/strecke/zustand.json` (Pfad für Tests einstellbar), kaputte, fehlende oder Nicht-Tafel-Dateien ergeben einen leeren Zustand; `projekt` liefert eine Kopie, `setzen` ersetzt an alter Stelle oder hängt an, `streichen` schreibt nur, wenn es etwas gab. Geschrieben wird atomar über `JsonSchreiber::DATEI.ablegen` (`indent=1`, `ensure_ascii=False`). `Tagebuch` schreibt JSONL-Zeilen `zeit`, `art`, `projekt`, `text` (Text UTF-8-sicher auf 4000 Zeichen gekürzt) in die Datei des Heims nach `Ort.TAGEBUECHER`, ohne zugeordnete Datei nur ins Protokoll. `lesen` nimmt je Tagebuch die letzten 400 Zeilen (Zeilen getrennt wie Pythons `splitlines`, kaputtes UTF-8 ersetzt), überspringt fehlende Dateien und kaputte Zeilen, filtert nach `art`, sortiert stabil nach `zeit` und liefert die letzten `anzahl` (0 liefert wie Pythons `[-0:]` alles). Neu `Uhr::jetzt` (wie `time.time()`).
- Bewusste Abweichung von Python, wo Python abstürzen würde: Tagebuchzeilen, die kein JSON-Objekt sind, werden übersprungen, und ein `zeit`, das keine Zahl ist, zählt beim Sortieren als 0.
- Tests: Unit-Tests in temporären Ordnern (Python-Format, keine liegende Zwischendatei, kaputte Dateien, Schreibfehler, Kürzen an Mehrbyte-Grenzen, `splitlines`-Trenner, 400-Zeilen-Grenze, Filter, Sortierung), Rundreisen gegen `tests/beispiele/zustand.json` und `tagebuch.jsonl` Byte für Byte, Eigenschaftstest über `Dice` mit zufälligen Tagebüchern aus gültigen, abgeschnittenen und kaputten Zeilen gegen ein Modell der Python-Logik.

## 0.1.1 (2026-12-09)

- Erste öffentliche Fassung der Werft in Python, als Vorstufe für den Umbau nach Rust.
- Vier Karten: Projekt, Regeln, Momentaufnahme, Auftrag. Aufträge laufen vollautomatisch: zerlegen, bauen, prüfen, reparieren, veröffentlichen.
- Gründen neuer Projekte (Rust, Rust + WebAssembly, Python, Vanilla JS) mit eigener Vorschau je Projekt in einer Sandbox.
- Selbst-Update mit Probelauf und Rücksprung.
- Installer `strecke.py installieren` für jeden Ubuntu-Rechner. Alles Rechnerspezifische steht in `/etc/werft/einstellungen.json`.
