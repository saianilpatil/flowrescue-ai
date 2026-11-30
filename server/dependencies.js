import { builtinModules } from "node:module";
import path from "node:path";

const builtins = new Set(builtinModules.map((name) => name.replace(/^node:/, "")));
const sourceExtensions = [".js", ".jsx", ".ts", ".tsx"];

// Read import syntax as data. This intentionally rejects unfamiliar new module
// expressions instead of guessing what they will resolve to at runtime.
function tokens(code) {
  const result = [];
  for (let i = 0; i < code.length;) {
    const char = code[i];
    if (/\s/.test(char)) { i++; continue; }
    if (char === "/" && code[i + 1] === "/") {
      i = code.indexOf("\n", i + 2);
      if (i < 0) break;
      continue;
    }
    if (char === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      if (end < 0) { result.push({ value: "?" }); break; }
      i = end + 2;
      continue;
    }
    if (char === "'" || char === '"' || char === "`") {
      const quote = char;
      let value = "";
      let escaped = false;
      let closed = false;
      i++;
      for (; i < code.length; i++) {
        if (code[i] === "\\") { escaped = true; value += code[i++] + (code[i] || ""); continue; }
        if (code[i] === quote) { i++; closed = true; break; }
        value += code[i];
      }
      result.push({ type: quote === "`" ? "template" : "string",
        value, uncertain: escaped || !closed });
      if (quote === "`" && /\b(?:import|require)\b/.test(value)) result.push({ value: "?" });
      continue;
    }
    if (/[A-Za-z_$]/.test(char)) {
      const start = i++;
      while (i < code.length && /[A-Za-z0-9_$]/.test(code[i])) i++;
      result.push({ value: code.slice(start, i) });
      continue;
    }
    result.push({ value: char });
    i++;
  }
  return result;
}

function references(code) {
  const list = [];
  const input = tokens(code);
  const add = (token) => list.push(token?.type === "string" && !token.uncertain
    ? token.value : "<unverified module expression>");
  for (let i = 0; i < input.length; i++) {
    const value = input[i].value;
    if (value === "?") { list.push("<unverified module expression>"); continue; }
    if (value === "createRequire") {
      list.push("<unverified module expression>");
      continue;
    }
    if (input[i].type === "string" && value === "require" &&
        input[i - 1]?.value === "[" && input[i + 1]?.value === "]" &&
        input[i + 2]?.value === "(") {
      add(input[i + 4]?.value === ")" ? input[i + 3] : null);
      continue;
    }
    if (value === "require" && input[i + 1]?.value === "(") {
      add(input[i + 3]?.value === ")" ? input[i + 2] : null);
      continue;
    }
    if (value === "require" && input[i + 1]?.value !== "(") {
      list.push("<unverified module expression>");
      continue;
    }
    if (value !== "import" && value !== "export") continue;
    if (value === "import" && input[i + 1]?.value === ".") continue; // import.meta
    if (value === "import" && input[i + 1]?.value === "(") {
      add(input[i + 3]?.value === ")" ? input[i + 2] : null);
      continue;
    }
    if (value === "import" && input[i + 1]?.type === "string") {
      add(input[i + 1]);
      continue;
    }
    let found = false;
    for (let j = i + 1; j < Math.min(input.length, i + 80); j++) {
      if (input[j].value === ";" || input[j].value === "import" ||
          input[j].value === "export") break;
      if (input[j].value === "from") {
        add(input[j + 1]);
        found = true;
        break;
      }
    }
    if (value === "import" && !found) list.push("<unverified module expression>");
  }
  return list;
}

function nearestManifest(file, sourceMap) {
  let dir = path.posix.dirname(file);
  while (true) {
    const candidate = dir === "." ? "package.json" : `${dir}/package.json`;
    if (sourceMap.has(candidate)) return sourceMap.get(candidate).content;
    if (dir === ".") return null;
    dir = path.posix.dirname(dir);
  }
}

function declaredPackage(specifier, file, sourceMap) {
  const name = specifier.startsWith("@")
    ? specifier.split("/").slice(0, 2).join("/") : specifier.split("/")[0];
  // Package export maps are not present in imported archives. A declaration
  // establishes the package root, not an arbitrary internal subpath.
  if (specifier !== name ||
      !/^(?:@[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9._-]+)$/.test(name)) return false;
  try {
    const manifest = JSON.parse(nearestManifest(file, sourceMap));
    const version = manifest?.dependencies?.[name];
    return typeof version === "string" && version.length > 0 &&
      !/^(?:file:|link:|workspace:|https?:|git\+|\.\.?\/)/.test(version);
  } catch { return false; }
}

function available(specifier, file, sourceMap) {
  if (specifier === "<unverified module expression>" || !specifier ||
      /[?#\\\0]/.test(specifier)) return false;
  if (specifier.startsWith("node:")) return builtins.has(specifier.slice(5));
  if (builtins.has(specifier)) return true;
  if (specifier.startsWith(".")) {
    const target = path.posix.normalize(path.posix.join(path.posix.dirname(file), specifier));
    if (target.startsWith("../") || target === ".." || target.startsWith("/")) return false;
    const candidates = [target, ...sourceExtensions.map((ext) => target + ext),
      ...sourceExtensions.map((ext) => `${target}/index${ext}`)];
    return candidates.some((candidate) => sourceExtensions.some((ext) => candidate.endsWith(ext)) &&
      sourceMap.has(candidate));
  }
  if (specifier.startsWith("/") || specifier.startsWith("#")) return false;
  return declaredPackage(specifier, file, sourceMap);
}

export function validateNewDependencies(sources, proposals) {
  if (!Array.isArray(sources) || !Array.isArray(proposals) ||
      sources.some((source) => typeof source?.name !== "string" ||
        typeof source?.content !== "string")) return false;
  const sourceMap = new Map(sources.map((source) => [source.name, source]));
  for (const proposal of proposals) {
    const source = sourceMap.get(proposal.path);
    if (!source || proposal.path.endsWith("/package.json") ||
        proposal.path === "package.json") return false;
    const lines = source.content.split("\n");
    lines.splice(proposal.startLine - 1, proposal.endLine - proposal.startLine + 1,
      ...proposal.replacement.split("\n"));
    const before = references(source.content);
    const replacementRefs = references(proposal.replacement);
    if (replacementRefs.includes("<unverified module expression>")) return false;
    for (const specifier of references(lines.join("\n"))) {
      const baselineIndex = before.indexOf(specifier);
      if (baselineIndex >= 0) before.splice(baselineIndex, 1);
      else if (!available(specifier, proposal.path, sourceMap)) return false;
    }
  }
  return true;
}
