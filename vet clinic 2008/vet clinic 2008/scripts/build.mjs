import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";

const directory = new URL("../worker/icons/", import.meta.url);
const icons = await Promise.all(
  Array.from({length: 10}, (_, index) =>
    readFile(new URL(index + ".webp", directory), "base64")
  )
);
const source = await readFile(new URL("../worker/index.js", import.meta.url), "utf8");
await Promise.all([
  mkdir(new URL("../dist/server/", import.meta.url), { recursive: true }),
  mkdir(new URL("../dist/.openai/", import.meta.url), { recursive: true }),
]);
await Promise.all([
  writeFile(new URL("../dist/server/index.js", import.meta.url),
    source + "\nconst iconPayloads = " + JSON.stringify(icons) + ";\n"),
  copyFile(new URL("../.openai/hosting.json", import.meta.url),
    new URL("../dist/.openai/hosting.json", import.meta.url)),
]);
console.log("Built dist/server/index.js");
