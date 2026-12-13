// Tests for the deploy configuration itself (node:test, `npm run test:config`).
//
// The Worker suite runs against Miniflare, which would not notice if
// wrangler.toml switched observability on or grew a third binding. Both are
// promises in README.md: no request logs, and a Worker that can reach
// nothing but its own bucket and database. This file keeps them, and checks
// that the deploy button will create the resources, run the migrations and
// ask for SETUP_CODE.
//
// The parser is deliberately tiny (section headers, `key = value` lines,
// comments): wrangler.toml uses nothing else, and any construct it does not
// know is itself reported as a problem.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (f) => readFileSync(path.join(root, f), "utf8");
const TOML = read("wrangler.toml");
const PKG = JSON.parse(read("package.json"));

/** Every section, and the keys each may hold. Anything else is a problem. */
const ALLOWED = {
  "": ["name", "main", "compatibility_date", "workers_dev", "preview_urls", "logpush"],
  observability: ["enabled"],
  "[[r2_buckets]]": ["binding", "bucket_name"],
  "[[d1_databases]]": ["binding", "database_name", "migrations_dir"],
};

/** -> { sections: {name: [{key: value}, ...]}, problems: [] } */
function parse(text) {
  const sections = { "": [{}] };
  const problems = [];
  let current = "";
  for (const [i, raw] of text.split("\n").entries()) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (line === "" || line.startsWith("#")) continue;
    let m;
    if ((m = /^\[\[([^\]]+)\]\]$/.exec(line))) {
      current = `[[${m[1].trim()}]]`;
      (sections[current] ??= []).push({});
    } else if ((m = /^\[([^\]]+)\]$/.exec(line))) {
      current = m[1].trim();
      if (sections[current]) problems.push(`line ${i + 1}: [${current}] twice`);
      sections[current] = [{}];
    } else if ((m = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line))) {
      sections[current].at(-1)[m[1]] = m[2];
    } else {
      problems.push(`line ${i + 1}: not understood: ${line}`);
    }
  }
  return { sections, problems };
}

function problems(text) {
  const { sections, problems: out } = parse(text);
  for (const [name, tables] of Object.entries(sections)) {
    if (!(name in ALLOWED)) {
      out.push(`section ${name} is not allowed (only R2 BLOBS, D1 DB, observability off)`);
      continue;
    }
    for (const table of tables) {
      for (const key of Object.keys(table)) {
        if (!ALLOWED[name].includes(key)) out.push(`${name || "top level"}: key ${key} is not allowed`);
      }
    }
    if (name.startsWith("[[") && tables.length !== 1) out.push(`${name}: ${tables.length} tables, expected 1`);
  }
  if (sections["[[r2_buckets]]"]?.[0]?.binding !== '"BLOBS"') out.push("the R2 bucket must be bound as BLOBS");
  if (sections["[[d1_databases]]"]?.[0]?.binding !== '"DB"') out.push("the D1 database must be bound as DB");
  if (sections["[[d1_databases]]"]?.[0]?.migrations_dir !== '"migrations"') out.push("D1 migrations_dir must be migrations");
  if (sections.observability?.[0]?.enabled !== "false") out.push("observability must be present with enabled = false");
  if (sections[""][0].logpush !== "false") out.push("logpush must be false");
  if (sections[""][0].preview_urls !== "false") out.push("preview_urls must be false");
  if (sections[""][0].workers_dev !== "true") out.push("workers_dev must be true (the user has no domain)");
  return out;
}

describe("wrangler.toml", () => {
  it("declares only R2 BLOBS and D1 DB, without resource ids; observability and Logpush off", () => {
    assert.deepEqual(problems(TOML), []);
  });

  // The checker itself: each of these edits must be caught.
  for (const [what, edit] of [
    ["observability switched on", (t) => t.replace("[observability]\nenabled = false", "[observability]\nenabled = true")],
    ["observability removed", (t) => t.replace("[observability]\nenabled = false", "")],
    ["observability logs on", (t) => `${t}\n[observability.logs]\nenabled = true\n`],
    ["Logpush on", (t) => t.replace("logpush = false", "logpush = true")],
    ["Logpush removed", (t) => t.replace("logpush = false", "")],
    ["preview URLs on", (t) => t.replace("preview_urls = false", "preview_urls = true")],
    ["a second R2 bucket", (t) => `${t}\n[[r2_buckets]]\nbinding = "MORE"\nbucket_name = "x"\n`],
    ["the R2 binding renamed", (t) => t.replace('binding = "BLOBS"', 'binding = "FILES"')],
    ["a second D1 database", (t) => `${t}\n[[d1_databases]]\nbinding = "DB2"\n`],
    ["a D1 database id", (t) => t.replace('database_name = "dogear-sync"', 'database_name = "dogear-sync"\ndatabase_id = "abc"')],
    ["a KV namespace", (t) => `${t}\n[[kv_namespaces]]\nbinding = "KV"\n`],
    ["a Durable Object", (t) => `${t}\n[[durable_objects.bindings]]\nname = "X"\nclass_name = "Y"\n`],
    ["a queue", (t) => `${t}\n[[queues.producers]]\nbinding = "Q"\nqueue = "q"\n`],
    ["an analytics dataset", (t) => `${t}\n[[analytics_engine_datasets]]\nbinding = "AE"\n`],
    ["vars", (t) => `${t}\n[vars]\nX = "1"\n`],
    ["an AI binding", (t) => `${t}\n[ai]\nbinding = "AI"\n`],
    ["a service binding", (t) => t.replace('name = "dogear-sync"\nmain', 'name = "dogear-sync"\nservices = [{ binding = "X", service = "y" }]\nmain')],
    ["a tail consumer", (t) => t.replace('name = "dogear-sync"\nmain', 'name = "dogear-sync"\ntail_consumers = [{ service = "t" }]\nmain')],
    ["an environment", (t) => `${t}\n[env.prod]\nname = "x"\n`],
  ]) {
    it(`would catch: ${what}`, () => {
      const edited = edit(TOML);
      assert.notEqual(edited, TOML, "the edit applied");
      assert.ok(problems(edited).length > 0, what);
    });
  }
});

describe("the deploy button", () => {
  it("runs the D1 migrations (by binding name) before deploying", () => {
    assert.equal(PKG.scripts.deploy, "npm run db:migrations:apply && wrangler deploy");
    assert.equal(PKG.scripts["db:migrations:apply"], "wrangler d1 migrations apply DB --remote");
  });

  it("has numbered SQL migrations creating devices, pairings, heads, meta, audio and batches", () => {
    const files = readdirSync(path.join(root, "migrations")).filter((f) => f.endsWith(".sql"));
    assert.ok(files.length >= 1);
    for (const f of files) assert.match(f, /^\d{4}_[a-z0-9_]+\.sql$/);
    const sql = files.map((f) => read(`migrations/${f}`)).join("\n");
    for (const table of ["devices", "pairings", "heads", "meta", "audio", "batches"]) assert.match(sql, new RegExp(`CREATE TABLE ${table} \\(`));
  });

  it("asks for SETUP_CODE, with no usable default, and says to paste DogEar's code", () => {
    const example = read(".dev.vars.example");
    const lines = example.split("\n").filter((l) => l.trim() && !l.trim().startsWith("#"));
    assert.deepEqual(lines, ["SETUP_CODE="]);
    assert.match(PKG.cloudflare.bindings.SETUP_CODE.description, /Paste the setup code shown in DogEar's window/);
  });

  it("describes only BLOBS, DB and SETUP_CODE", () => {
    assert.deepEqual(Object.keys(PKG.cloudflare.bindings).sort(), ["BLOBS", "DB", "SETUP_CODE"]);
  });

  it("has zero runtime dependencies", () => {
    assert.equal(PKG.dependencies, undefined);
  });

  it("never commits a real .dev.vars", () => {
    assert.match(read(".gitignore"), /^\.dev\.vars$/m);
  });
});
