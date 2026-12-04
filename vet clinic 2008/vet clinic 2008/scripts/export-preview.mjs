import { writeFile } from "node:fs/promises";
import "./build.mjs";

const { default: worker } = await import("../dist/server/index.js");
const get = path => worker.fetch(new Request("https://preview.invalid" + path), {}, {});
const [page, css, js] = await Promise.all(
  ["/", "/style.css", "/app.js"].map(async path => (await get(path)).text()),
);
const icons = await Promise.all(Array.from({ length: 10 }, async (_, index) => {
  const response = await get("/icons/" + index + ".webp");
  return "data:image/webp;base64," + Buffer.from(await response.arrayBuffer()).toString("base64");
}));
const script = js.replace(/\);$/, ", " + JSON.stringify(icons) + ");");
const document = page
  .replace('<link rel="stylesheet" href="/style.css">', () => "<style>" + css + "</style>")
  .replace('<script src="/app.js" defer></script>', "")
  .replace("</body>", () => "<script>" + script.replace(/<\/script/gi, "<\\/script") + "</script></body>");
await writeFile(new URL("../Vet Clinic - Preview.html", import.meta.url), document);
console.log("Updated Vet Clinic - Preview.html");
