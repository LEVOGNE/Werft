import fs from "node:fs";
const f = "src/fundament.rs";
const L = fs.readFileSync(f, "utf8").split("\n");
for (let i = 3446; i < 3500; i++) {
  L[i] = L[i]
    .replace(/^struct Dice/, "pub(crate) struct Dice")
    .replace(/^    zustand:/, "    pub(crate) zustand:")
    .replace(/^    (fn|const) /, "    pub(crate) $1 ");
}
const t = L.findIndex((l) => l.startsWith("pub(crate) mod tests"));
for (let i = t; i < L.length; i++) {
  L[i] = L[i]
    .replace(/^    fn ordner\(/, "    pub(crate) fn ordner(")
    .replace(/^    struct (Netzattrappe|Opensslattrappe|Kiattrappe)/, "    pub(crate) struct $1");
}
fs.writeFileSync(f, L.join("\n"));
