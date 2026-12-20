import fs from "node:fs";
const f = "src/fundament.rs";
const L = fs.readFileSync(f, "utf8").split("\n");
const s = L.findIndex((l) => l.startsWith("    pub(crate) struct Netzattrappe"));
let ctx = null;
for (let i = s; i < L.length; i++) {
  const l = L[i];
  if (/^    \S/.test(l) && !/^    [}#]/.test(l)) {
    if (/^    impl\b/.test(l)) ctx = /^    impl[^{]*\bfor\b/.test(l) ? "traitimpl" : "impl";
    else if (/^    pub\(crate\) struct\b/.test(l)) ctx = "struct";
    else ctx = "other";
  }
  if (ctx === "impl") L[i] = l.replace(/^        (fn|const) /, "        pub(crate) $1 ");
  if (ctx === "struct") L[i] = l.replace(/^        (\w+): /, "        pub(crate) $1: ");
}
fs.writeFileSync(f, L.join("\n"));
