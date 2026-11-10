// Test-only third-party IdP. Never mount these endpoints on a production host.
import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";

export function startExternalIdP(cert: string, key: string) {
  const signing = generateKeyPairSync("rsa", { modulusLength: 2048 });
  // Deliberately omit optional use/alg and include unknown provider metadata,
  // unlike the local SDK's strict JWK profile.
  const jwk = { ...signing.publicKey.export({ format: "jwk" }), kid: "third-party-key", vendor_metadata: "ignored" };
  const codes = new Map<string, { nonce: string; challenge: string; redirect: string; client: string; mode: string }>();
  let origin = "";
  let exchanges = 0;
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0, tls: { cert, key },
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === "/.well-known/openid-configuration") return Response.json({
        issuer: origin, authorization_endpoint: origin + "/authorize", token_endpoint: origin + "/token",
        jwks_uri: origin + "/jwks", id_token_signing_alg_values_supported: ["RS256"],
      });
      if (url.pathname === "/jwks") return Response.json({ keys: [jwk] });
      if (url.pathname === "/authorize") {
        const q = url.searchParams;
        if (q.get("client_id") !== "external-rp" || q.get("response_type") !== "code" || q.get("code_challenge_method") !== "S256" || !q.get("nonce") || !q.get("state")) return new Response("invalid request", { status: 400 });
        const code = randomUUID();
        codes.set(code, { nonce: q.get("nonce")!, challenge: q.get("code_challenge")!, redirect: q.get("redirect_uri")!, client: q.get("client_id")!, mode: q.get("test_mode") ?? "" });
        const callback = new URL(q.get("redirect_uri")!);
        callback.searchParams.set("code", code); callback.searchParams.set("state", q.get("state")!);
        return Response.redirect(callback.toString(), 302);
      }
      if (url.pathname === "/token") {
        exchanges++;
        const q = new URLSearchParams(await request.text());
        const code = q.get("code") ?? "", attempt = codes.get(code);
        codes.delete(code);
        if (!attempt || request.headers.get("authorization") !== "Basic " + btoa("external-rp:external-secret") || q.get("grant_type") !== "authorization_code" || q.get("redirect_uri") !== attempt.redirect || createHash("sha256").update(q.get("code_verifier") ?? "").digest("base64url") !== attempt.challenge) return Response.json({ error: "invalid_grant" }, { status: 400 });
        const now = Math.floor(Date.now() / 1000);
        const claims: Record<string, any> = {
          iss: origin, sub: "external-alice", aud: [attempt.client, "third-party-api"], azp: attempt.client,
          iat: now, exp: now + 300, auth_time: now, nonce: attempt.nonce,
          email: "external@example.test", email_verified: true, name: "External Alice",
          groups: ["external-admin"], vendor_object: { nested: true },
        };
        switch (attempt.mode) {
          case "nonce": claims.nonce = "wrong"; break;
          case "audience": claims.aud = ["wrong"]; break;
          case "azp": claims.azp = "wrong"; break;
          case "missing-azp": delete claims.azp; break;
          case "issuer": claims.iss = "https://wrong.example"; break;
          case "expired": claims.exp = now - 60; break;
        }
        const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: jwk.kid, typ: "JWT" })).toString("base64url");
        const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
        const input = header + "." + payload;
        const signature = sign("RSA-SHA256", Buffer.from(input), signing.privateKey).toString("base64url");
        const id = input + "." + (attempt.mode === "signature" ? "x".repeat(signature.length) : signature);
        return Response.json({ access_token: "upstream-secret-not-for-local-api", token_type: "Bearer", id_token: id });
      }
      return new Response("not found", { status: 404 });
    },
  });
  origin = `https://localhost:${server.port}`;
  return { origin, server, exchanges: () => exchanges };
}
