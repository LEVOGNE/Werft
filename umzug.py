from pathlib import Path

haupt = Path("src/main.rs")
fach = Path("src/fach.rs")
zeilen = haupt.read_text(encoding="utf-8").split("\n")
block = zeilen[6129:11801]
assert block[0] == "    mod fach {", block[0]
assert block[-1] == "    }", block[-1]
assert zeilen[6128] == "" and zeilen[11801] == "}"
text = "\n".join(block).replace("crate::tests::ordner", "crate::fundament::tests::ordner")
text = text.replace("    mod fach {", "    pub(crate) mod fach {", 1)
kopf = "\n#[cfg(test)]\npub(crate) mod tests {\n    use crate::fundament::tests::{Kiattrappe, Netzattrappe, ordner};\n\n"
inhalt = fach.read_text(encoding="utf-8")
assert inhalt.endswith("\n")
fach.write_text(inhalt + kopf + text + "\n}\n", encoding="utf-8")
haupt.write_text("\n".join(zeilen[:6128] + zeilen[11801:]), encoding="utf-8")
