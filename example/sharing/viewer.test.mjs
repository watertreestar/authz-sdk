import { test } from "node:test";
import assert from "node:assert/strict";
import { createSharedAccess } from "./viewer.js";
const key = `bt1.${"a".repeat(22)}.${"b".repeat(43)}`;
const short = `bt1.${"c".repeat(22)}.${"d".repeat(43)}`;

test("long share key directly accesses only same-origin readonly share APIs", async () => {
  globalThis.window = { location: { origin: "https://reports.example" } };
  const calls = [];
  globalThis.fetch = async (url, options) => { calls.push({url,options}); return {status:200}; };
  const access = createSharedAccess({shareKey:key});
  await access.request("/api/shared/views/42");
  assert.equal(calls.length,1);
  assert.equal(calls[0].options.headers.get("Authorization"),`Share ${key}`);
  assert.equal(calls[0].options.credentials,"omit");
  await assert.rejects(access.request("https://evil.example/api/shared/views/42"));
  await assert.rejects(access.request("/api/admin/users"));
  await assert.rejects(access.request("/api/shared/views/42",{method:"POST"}));
  access.close(); await assert.rejects(access.request("/api/shared/views/42"));
});
test("short credential renewal is deduplicated and does not require a parent backend", async () => {
  globalThis.window = { location: { origin: "https://reports.example" } };
  const originalNow = Date.now; let now = originalNow(); Date.now = () => now;
  let exchanges = 0, reads = 0;
  const caps = [{permission:"view.read",operation:"read",resource:{tenant_id:"t",app_id:"a",kind:"published-view",id:"42"}}];
  globalThis.fetch = async (url, options) => {
    assert.equal(url.origin,"https://reports.example");
    if (url.pathname === "/sharing/v1/exchanges") {
      exchanges++; const body = JSON.parse(options.body);
      assert.equal(body.share_key,key); assert.equal(body.capabilities[0].permission,"view.read");
      return {ok:true,json:async()=>({credential_type:"Share",credential:short,expires_at:new Date(now+60000).toISOString()})};
    }
    reads++; assert.equal(options.headers.get("Authorization"),`Share ${short}`); return {status:200};
  };
  const access = createSharedAccess({shareKey:key,useShortCredentials:true,capabilities:caps});
  caps[0].permission = "view.delete";
  try {
    await Promise.all([access.request("/api/shared/views/42"),access.request("/api/shared/views/42")]);
    assert.equal(exchanges,1); assert.equal(reads,2);
    now += 60000;
    await access.request("/api/shared/views/42"); assert.equal(exchanges,2);
  } finally {Date.now=originalNow;access.close();}
});
test("revoked share cannot renew and never falls back to anonymous access", async () => {
  globalThis.window = { location: { origin: "https://reports.example" } };
  let calls = 0; globalThis.fetch = async () => {calls++;return {ok:false,status:401};};
  const access = createSharedAccess({shareKey:key,useShortCredentials:true});
  await assert.rejects(access.request("/api/shared/views/42")); assert.equal(calls,1);access.close();
});
