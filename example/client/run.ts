// Launch the REAL host process, then run black-box HTTPS client journeys.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
const root = resolve(import.meta.dir, "../..");
const dir = await mkdtemp(join(tmpdir(), "iam-example-"));
const listener = createServer();
await new Promise<void>(r => listener.listen(0, "127.0.0.1", r));
const port = (listener.address() as any).port;
await new Promise<void>(r => listener.close(() => r()));
const base = `https://localhost:${port}`;
const executable = join(dir, process.platform === "win32" ? "server.exe" : "server");
const build = Bun.spawn(["go", "build", "-o", executable, "./example/server/cmd/server"], { cwd: root, stdout: "inherit", stderr: "inherit" });
if (await build.exited !== 0) throw new Error("host build failed");
const server = Bun.spawn([executable, "-addr", `127.0.0.1:${port}`, "-issuer", base, "-dev-cert-dir", dir], { cwd: root, stdout: "inherit", stderr: "inherit" });
try {
  for (let n = 0; n < 150; n++) {
    if (await Bun.file(join(dir, "server.crt")).exists()) break;
    await Bun.sleep(100);
  }
  const ca = await Bun.file(join(dir, "server.crt")).text();
  for (let n = 0; ; n++) {
    try { const r = await fetch(base + "/health", { tls: { ca } }); if (r.ok) break; } catch {}
    if (n > 100) throw new Error("host readiness timeout");
    await Bun.sleep(100);
  }
  const tests = Bun.spawn(["bun", "test", "./example/client/journeys.test.ts"], { cwd: root, env: { ...process.env, EXAMPLE_URL: base, EXAMPLE_CA: join(dir, "server.crt") }, stdout: "inherit", stderr: "inherit" });
  const status = await tests.exited;
  if (status !== 0) process.exitCode = status;
  // Go's TLS client exercises real mTLS certificate negotiation (including
  // deliberately untrusted certificates) against the SAME host implementation.
  const networkTests=Bun.spawn(["go","test","-count=1","-v","./example/server/..."],{cwd:root,stdout:"inherit",stderr:"inherit"});
  const networkStatus=await networkTests.exited;
  if(networkStatus!==0)process.exitCode=networkStatus;
} finally {
  server.kill(); await server.exited;
  await rm(dir, { recursive: true, force: true });
}
