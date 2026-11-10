import { test, expect } from "bun:test";
const base = process.env.EXAMPLE_URL!;
const upstream = process.env.EXAMPLE_EXTERNAL_IDP!;
const ca = await Bun.file(process.env.EXAMPLE_CA!).text();
const admin = "Basic " + btoa("admin:admin-password");
const cookieName = "__Host-federation_session";

async function get(url: string, cookie = "") {
  return fetch(url, { headers: { cookie }, redirect: "manual", tls: { ca } });
}
function cookie(response: Response, name: string) {
  return response.headers.getSetCookie().find(v => v.startsWith(name + "="))?.split(";")[0] ?? "";
}
async function begin(mode = "") {
  const start = await get(base + "/federation/oidc/login");
  expect(start.status).toBe(302);
  const binding = cookie(start, "__Host-oidc_attempt");
  expect(binding).not.toBe("");
  const target = new URL(start.headers.get("location")!);
  expect(target.origin).toBe(upstream);
  expect(target.searchParams.get("code_challenge_method")).toBe("S256");
  expect(target.searchParams.get("nonce")).toBeTruthy();
  expect(target.searchParams.get("state")).toBeTruthy();
  // This test-only switch lives exclusively on the fixture IdP, never the SDK.
  if (mode) target.searchParams.set("test_mode", mode);
  const auth = await get(target.toString());
  expect(auth.status).toBe(302);
  const callback = auth.headers.get("location")!;
  expect(new URL(callback).origin).toBe(base);
  return { binding, callback };
}
async function login() {
  const attempt = await begin();
  const response = await get(attempt.callback, attempt.binding);
  expect(response.status).toBe(303);
  expect(response.headers.get("location")).toBe("/federation/session");
  const session = cookie(response, cookieName);
  expect(session).not.toBe("");
  const setCookie = response.headers.getSetCookie().find(v => v.startsWith(cookieName + "="))!;
  expect(setCookie.toLowerCase()).toContain("secure");
  expect(setCookie.toLowerCase()).toContain("httponly");
  expect(setCookie.toLowerCase()).toContain("samesite=lax");
  const current = await get(base + "/federation/session", session);
  expect(current.status).toBe(200);
  const principal = await current.json() as any;
  expect(principal.ID).toStartWith("federated-");
  expect(JSON.stringify(principal)).not.toContain("external-admin");
  expect(JSON.stringify(principal)).not.toContain("upstream-secret");
  return { ...attempt, session, principal };
}

test("external OIDC compatible Claims/multi-audience/JWKS → local session → local logout", async () => {
  const discovery = await get(upstream + "/.well-known/openid-configuration");
  const metadata = await discovery.json() as any;
  const keys = await (await get(metadata.jwks_uri)).json() as any;
  expect(keys.keys[0].use).toBeUndefined();
  expect(keys.keys[0].alg).toBeUndefined();
  expect(keys.keys[0].vendor_metadata).toBe("ignored");
  // The IdP returns custom string/array/object claims and two audiences with
  // matching azp. Success proves the network compatibility path is in use.
  const first = await login();
  expect((await get(first.callback, first.binding)).status).toBe(400);
  const second = await login();
  expect(second.principal.ID).toBe(first.principal.ID);
  expect(second.session).not.toBe(first.session);
  const logout = (origin: string) => fetch(base + "/federation/logout", { method: "POST", headers: { cookie: first.session, origin }, redirect: "manual", tls: { ca } });
  expect((await logout("https://evil.example")).status).toBe(403);
  const response = await logout(base);
  expect(response.status).toBe(204);
  expect(response.headers.getSetCookie().some(v => v.startsWith(cookieName + "=") && v.toLowerCase().includes("max-age=0"))).toBe(true);
  // Reuse the original cookie intentionally: the server-side session is revoked.
  expect((await get(base + "/federation/session", first.session)).status).toBe(401);
  expect((await get(base + "/federation/session", second.session)).status).toBe(200);
});

for (const mode of ["nonce", "audience", "azp", "missing-azp", "issuer", "expired", "signature"]) {
  test(`external OIDC rejects ${mode} without publishing session`, async () => {
    const attempt = await begin(mode);
    const response = await get(attempt.callback, attempt.binding);
    expect(response.status).toBe(401);
    expect(cookie(response, cookieName)).toBe("");
    expect((await get(attempt.callback, attempt.binding)).status).toBe(400);
  });
}

test("external OIDC rejects missing browser binding and wrong state", async () => {
  const attempt = await begin();
  expect((await get(attempt.callback)).status).toBe(400);
  const wrong = new URL(attempt.callback);
  wrong.searchParams.set("state", "wrong");
  expect((await get(wrong.toString(), attempt.binding)).status).toBe(401);
  expect((await get(attempt.callback, attempt.binding)).status).toBe(400);
});

test("external OIDC commit failure publishes neither cookie nor local session", async () => {
  const attempt = await begin();
  const fault = await fetch(base + "/admin/faults/commit", { method: "POST", headers: { authorization: admin, "content-type": "application/json" }, body: "{}", tls: { ca } });
  expect(fault.status).toBe(200);
  const response = await get(attempt.callback, attempt.binding);
  expect(response.status).toBe(503);
  expect(cookie(response, cookieName)).toBe("");
  expect((await get(attempt.callback, attempt.binding)).status).toBe(400);
  expect((await get(base + "/federation/session")).status).toBe(401);
});
