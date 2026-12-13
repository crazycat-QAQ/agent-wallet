import { chmod, copyFile, readFile, readdir, writeFile } from "node:fs/promises";
import { isBuiltin } from "node:module";
import { join, resolve, sep } from "node:path";
import { build } from "esbuild";

// Only the stateless EVM functions imported by this client are distributed.
const bundle = await build({
  entryPoints: ["src/ethers.ts"],
  outfile: "dist/ethers.js",
  platform: "node",
  target: "node24",
  format: "esm",
  bundle: true,
  metafile: true,
});
const [output] = Object.values(bundle.metafile.outputs);
for (const dependency of output.imports) {
  if (!isBuiltin(dependency.path)) throw new Error(`Unexpected runtime import: ${dependency.path}`);
}

const packages = new Set();
for (const [input, { bytesInOutput }] of Object.entries(output.inputs)) {
  if (!bytesInOutput) continue;
  const parts = resolve(input).split(sep);
  const start = parts.lastIndexOf("node_modules") + 1;
  if (start === 0) continue;
  const end = start + (parts[start].startsWith("@") ? 2 : 1);
  packages.add(parts.slice(0, end).join(sep));
}
const notices = [];
for (const dir of packages) {
  const { name, version, license } = JSON.parse(await readFile(join(dir, "package.json"), "utf8"));
  if (name === "ws") throw new Error("The wallet EVM codec must not include a WebSocket transport");
  const files = (await readdir(dir, { withFileTypes: true }))
    .filter((entry) => entry.isFile() && /^(licen[cs]e|notice)([._-].*)?$/i.test(entry.name))
    .map((entry) => entry.name).sort();
  if (!files.length) throw new Error(`Missing license for ${name}@${version}`);
  const texts = {};
  for (const file of files) texts[file] = await readFile(join(dir, file), "utf8");
  notices.push({ name, version, license, texts });
}
notices.sort((a, b) => a.name.localeCompare(b.name, "en"));
await writeFile("dist/ethers-notices.json", JSON.stringify(notices, null, 2) + "\n");
await copyFile(new URL("../../LICENSE", import.meta.url), "dist/LICENSE");
await chmod("dist/main.js", 0o755);
