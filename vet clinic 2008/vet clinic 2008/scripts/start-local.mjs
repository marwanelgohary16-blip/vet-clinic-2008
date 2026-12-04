import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import "./build.mjs";

const { default: worker } = await import("../dist/server/index.js");
const dataDir = resolve(process.env.VET_CLINIC_DATA_DIR || fileURLToPath(new URL("../.vet-local/", import.meta.url)));
mkdirSync(dataDir, { recursive: true });
const passwordPath = resolve(dataDir, "admin-password.txt");
try {
  writeFileSync(passwordPath, randomBytes(24).toString("base64url") + "\n", { flag: "wx", mode: 0o600 });
} catch (error) {
  if (error.code !== "EEXIST") throw error;
}

const sqlite = new DatabaseSync(resolve(dataDir, "site.sqlite"));
sqlite.exec(`
  CREATE TABLE IF NOT EXISTS local_migrations (name TEXT PRIMARY KEY);
  CREATE TABLE IF NOT EXISTS local_objects (id TEXT PRIMARY KEY, content BLOB NOT NULL);
`);
function transaction(action) {
  sqlite.exec("BEGIN IMMEDIATE");
  try {
    const result = action();
    sqlite.exec("COMMIT");
    return result;
  } catch (error) {
    sqlite.exec("ROLLBACK");
    throw error;
  }
}
const migrations = new URL("../drizzle/", import.meta.url);
const applied = sqlite.prepare("SELECT 1 FROM local_migrations WHERE name=?");
const record = sqlite.prepare("INSERT INTO local_migrations VALUES (?)");
for (const name of readdirSync(migrations).filter(name => name.endsWith(".sql")).sort()) {
  transaction(() => {
    if (applied.get(name)) return;
    sqlite.exec(readFileSync(new URL(name, migrations), "utf8"));
    record.run(name);
  });
}

const env = {
  ADMIN_AUTH_MODE: "local-password",
  ADMIN_PASSWORD: readFileSync(passwordPath, "utf8").trim(),
  DB: {
    prepare(query) {
      const stmt = sqlite.prepare(query);
      return { bind: (...args) => ({
        first: () => stmt.get(...args),
        all: () => ({ results: stmt.all(...args) }),
        run: () => ({ meta: stmt.run(...args) }),
      }) };
    },
    batch: statements => transaction(() => statements.map(stmt => stmt.run())),
  },
  BUCKET: {
    async put(id, stream) {
      const content = Buffer.from(await new Response(stream).arrayBuffer());
      sqlite.prepare("INSERT OR REPLACE INTO local_objects VALUES (?,?)").run(id, content);
    },
    get(id) {
      const row = sqlite.prepare("SELECT content FROM local_objects WHERE id=?").get(id);
      return row && { body: row.content };
    },
    delete(id) {
      sqlite.prepare("DELETE FROM local_objects WHERE id=?").run(id);
    },
  },
};
const port = Number(process.env.VET_CLINIC_PORT || 8787);
const origin = "http://localhost:" + port;
const ctx = { waitUntil: promise => Promise.resolve(promise).catch(error => console.error(error.message)) };
const server = createServer(async (incoming, outgoing) => {
  if (incoming.headers.host !== "localhost:" + port || !incoming.url?.startsWith("/")) {
    outgoing.writeHead(400).end("Open the site at " + origin);
    return;
  }
  try {
    const request = new Request(origin + incoming.url, {
      method: incoming.method,
      headers: incoming.headers,
      ...(incoming.method === "GET" || incoming.method === "HEAD" ? {} :
        { body: Readable.toWeb(incoming), duplex: "half" }),
    });
    const response = await worker.fetch(request, env, ctx);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    if (response.body) await pipeline(Readable.fromWeb(response.body), outgoing);
    else outgoing.end();
  } catch (error) {
    console.error(error.message);
    if (outgoing.headersSent) outgoing.destroy();
    else outgoing.writeHead(500).end("Local server error");
  }
});
server.listen(port, "127.0.0.1", () => {
  console.log("Site: " + origin);
  console.log("Admin: " + origin + "/#/admin");
  console.log("Your local admin password is saved in: " + passwordPath);
});
