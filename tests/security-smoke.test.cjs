"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const app = fs.readFileSync("app.js", "utf8");
const html = fs.readFileSync("index.html", "utf8");
const workerSource = fs.readFileSync("regex-worker.js", "utf8");

function extractFunction(source, name) {
  const start = source.indexOf("function " + name + "(");
  assert.notEqual(start, -1, name + " should exist");
  let depth = 0, opened = false, quote = null, escaped = false;
  for (let i = source.indexOf("{", start); i < source.length; i++) {
    const ch = source[i];
    if (quote) { if (escaped) escaped = false; else if (ch === "\\\\") escaped = true; else if (ch === quote) quote = null; continue; }
    if (ch === "\"" || ch === "'" || ch === "`") { quote = ch; continue; }
    if (ch === "{") { depth++; opened = true; }
    if (ch === "}" && opened && --depth === 0) return source.slice(start, i + 1);
  }
  throw new Error("Could not extract " + name);
}

test("core modules are present in the interface", () => {
  for (const id of ["passwordModule", "osintModule", "vaultSetup", "vaultDashboard", "osintResults"]) {
    assert.match(html, new RegExp('id="' + id + '"'));
  }
  assert.match(html, /data-module="password"/);
  assert.match(html, /data-module="osint"/);
});

test("vault cryptography uses AES-GCM and PBKDF2 with random salt and IV", () => {
  assert.match(app, /name:"AES-GCM",length:256/);
  assert.match(app, /name:"PBKDF2".*iterations:PBKDF2_ITERATIONS/s);
  assert.match(app, /PBKDF2_ITERATIONS=600000/);
  assert.match(app, /getRandomValues\(new Uint8Array\(12\)\)/);
  assert.match(app, /getRandomValues\(new Uint8Array\(16\)\)/);
  assert.match(app, /localStorage\.setItem\(VAULT_KEY/);
});

test("OSINT lookups have bounded request timeouts and explicit providers", () => {
  assert.match(app, /AbortSignal\.timeout\(10000\)/);
  assert.match(app, /https:\/\/rdap\.org\/domain\//);
  assert.match(app, /https:\/\/dns\.google\/resolve/);
});

test("domain validation rejects URLs without a valid public domain", () => {
  const fn = extractFunction(app, "validDomain");
  const validate = vm.runInNewContext("(" + fn + ")");
  assert.equal(validate("Example.com"), "example.com");
  assert.throws(() => validate("localhost"));
  assert.throws(() => validate("bad domain.com"));
  assert.throws(() => validate("-bad.example"));
});

function runWorker(message) {
  const result = {};
  const self = { postMessage(value) { result.value = value; } };
  vm.runInNewContext(workerSource, { self, RegExp });
  self.onmessage({ data: message });
  return result.value;
}

test("regex worker returns global matches and capture groups", () => {
  const result = runWorker({ pattern: "(ab)", flags: "g", sample: "ab xx ab" });
  assert.equal(result.ok, true);
  assert.equal(result.matches.length, 2);
  assert.deepEqual(Array.from(result.matches[0].groups), ["ab"]);
});

test("regex worker handles zero-length matches without looping forever", () => {
  const result = runWorker({ pattern: "^", flags: "g", sample: "abc" });
  assert.equal(result.ok, true);
  assert.equal(result.matches.length, 1);
});

test("regex worker reports invalid expressions", () => {
  const result = runWorker({ pattern: "[", flags: "", sample: "text" });
  assert.equal(result.ok, false);
  assert.match(result.error, /regular expression|unterminated/i);
});
