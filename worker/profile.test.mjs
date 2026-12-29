import assert from "node:assert/strict";
import test from "node:test";
import { PLACEHOLDER, respond } from "./profile.js";

const template = `<string>${PLACEHOLDER}.dns.example</string>`;
const label = "0a".repeat(16);

test("the label of the URL ends up in the profile", async () => {
  for (const path of [`/${label}`, `/${label}.mobileconfig`]) {
    const r = respond("GET", path, template);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), "application/x-apple-aspen-config");
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.equal(await r.text(), `<string>${label}.dns.example</string>`);
  }
});

test("anything that is not a label is refused", () => {
  const bad = ["/", "/favicon.ico", `/${label}x`, `/${label.slice(1)}`, `/${label}/`, `/${label.toUpperCase()}`, `/<${label.slice(1)}`, `/a/${label}`];
  for (const path of bad) assert.equal(respond("GET", path, template).status, 404, path);
});

test("only reads, and HEAD has no body", async () => {
  assert.equal(respond("POST", `/${label}`, template).status, 405);
  assert.equal(await respond("HEAD", `/${label}`, template).text(), "");
});
