import fs from "node:fs";
const f = "src/fundament.rs";
const L = fs.readFileSync(f, "utf8").split("\n");
let ctx = null;
let inTests = false;
const out = [];
for (let i = 0; i < L.length; i++) {
  let l = L[i];
  if (/^#\[cfg\(test\)\]/.test(l)) inTests = true;
  if (!inTests) {
    if (/^\S/.test(l) && !/^[}#)]/.test(l)) {
      if (/^(struct|enum|trait|fn|const|static|type|mod|union)\b/.test(l)) l = "pub(crate) " + l;
      if (/^impl\b/.test(l)) ctx = /^impl[^{]*\bfor\b/.test(l) ? "traitimpl" : "impl";
      else if (/^pub\(crate\) struct\b/.test(l)) ctx = l.includes("{") && !l.trimEnd().endsWith("}") ? "struct" : null;
      else ctx = "other";
    }
    if (ctx === "impl") l = l.replace(/^    (async fn|fn|const|type)\b/, "    pub(crate) $1");
    if (ctx === "struct") l = l.replace(/^    (\w+): /, "    pub(crate) $1: ");
    if (/^pub\(crate\) struct \w+(<[^>]*>)?\(/.test(l))
      l = l.replace(/\(([^)]*)\)/, (_, a) => "(" + a.split(",").map((s) => (s.trim() ? "pub(crate) " + s.trim() : s)).join(", ") + ")");
  }
  out.push(l);
}
fs.writeFileSync(f, out.join("\n"));
