import { test } from "node:test";
import assert from "node:assert/strict";
import { attachEmbeddedFrame } from "./parent.js";
import { startEmbeddedFrame } from "./frame.js";

const credential = `bt1.${"a".repeat(22)}.${"b".repeat(43)}`;
function browser(origin) {
  const listeners = new Set();
  return { location: { origin }, addEventListener: (_, f) => listeners.add(f),
    removeEventListener: (_, f) => listeners.delete(f),
    async message(event) { await Promise.all([...listeners].map(f => f(event))); } };
}
test("parent checks source/origin and rejects an old page's outstanding response", async () => {
  globalThis.window = browser("https://partner.example");
  const sent = [], requests = [], pending = [];
  const frame = { contentWindow: { postMessage: (...v) => sent.push(v) } };
  const stop = attachEmbeddedFrame({ iframe: frame, iframeOrigin: "https://reports.example",
    frameURL: "https://reports.example/embed/frame",
    requestLaunch: data => { requests.push(data); return new Promise(resolve => pending.push(resolve)); } });
  const event = id => ({ source: frame.contentWindow, origin: "https://reports.example",
    data: { v: 1, type: "authz.embed.ready", frame_id: id.repeat(22), code_challenge: "c".repeat(43) } });
  await window.message({ ...event("a"), origin: "https://evil.example" });
  await window.message({ ...event("a"), source: {} });
  assert.equal(requests.length, 0);
  const first = window.message(event("a"));
  const second = window.message(event("b"));
  pending[0]({ launch_code: credential }); await first;
  assert.equal(sent.length, 0);
  pending[1]({ launch_code: credential }); await second;
  assert.equal(sent.length, 1);
  assert.equal(sent[0][0].frame_id, "b".repeat(22));
  assert.equal(sent[0][1], "https://reports.example");
  await window.message(event("b")); assert.equal(requests.length, 2);
  stop();
});

test("iframe binds verifier, exchanges once and never sends its grant to the parent", async () => {
  const sent = [], fetched = [];
  const parent = { postMessage: (...v) => sent.push(v) };
  globalThis.window = browser("https://reports.example"); window.parent = parent;
  globalThis.fetch = async (url, options) => {
    fetched.push({ url, options });
    return { ok: true, status: 200, json: async () => ({ authorization_type: "Embed",
      grant: credential, expires_at: new Date(Date.now() + 30000).toISOString() }) };
  };
  const handle = await startEmbeddedFrame({ parentOrigin: "https://partner.example" });
  try {
    const ready = sent[0][0];
    const event = { source: parent, origin: "https://partner.example",
      data: { v: 1, type: "authz.embed.launch", frame_id: ready.frame_id, launch_code: credential } };
    await window.message({ ...event, source: {} });
    await window.message({ ...event, origin: "https://evil.example" });
    await window.message({ ...event, data: { ...event.data, frame_id: "other" } });
    assert.equal(fetched.length, 0);
    await window.message(event); await window.message(event);
    assert.equal(fetched.length, 1);
    const exchanged = JSON.parse(fetched[0].options.body);
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(exchanged.code_verifier));
    assert.equal(Buffer.from(hash).toString("base64url"), ready.code_challenge);
    assert.ok(!JSON.stringify(sent).includes(exchanged.code_verifier));
    assert.ok(!JSON.stringify(sent).includes(credential));
    await assert.rejects(handle.request("https://evil.example/api/embed/report"));
    await assert.rejects(handle.request("/api/admin/users"));
    await handle.request("/api/embed/reports/42");
    assert.equal(fetched[1].options.headers.get("Authorization"), `Embed ${credential}`);
    assert.equal(fetched[1].options.credentials, "omit");
  } finally { handle.close(); }
  await assert.rejects(handle.request("/api/embed/reports/42"));
});

test("lost exchange response closes the frame and cannot replay the launch code", async () => {
  const sent = []; let calls = 0;
  const parent = { postMessage: data => sent.push(data) };
  globalThis.window = browser("https://reports.example"); window.parent = parent;
  globalThis.fetch = async () => { calls++; throw new Error("response lost after commit"); };
  const handle = await startEmbeddedFrame({ parentOrigin: "https://partner.example" });
  const event = { source: parent, origin: "https://partner.example",
    data: { v: 1, type: "authz.embed.launch", frame_id: handle.frameID, launch_code: credential } };
  await window.message(event); await window.message(event);
  assert.equal(calls, 1);
  assert.equal(sent.at(-1).type, "authz.embed.closed");
  await assert.rejects(handle.request("/api/embed/reports/42"));
  handle.close();
});
