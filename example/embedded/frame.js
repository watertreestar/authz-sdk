// Runs only in B's public iframe bootstrap. No credential is put in a URL,
// cookie, browser storage, or a message to the parent.
export async function startEmbeddedFrame({ parentOrigin,
  exchangeURL = "/embed/v1/exchanges", onAuthorized = () => {}, onClosed = () => {} }) {
  const ownOrigin = window.location.origin;
  const parentURL = new URL(parentOrigin);
  if (window.parent === window || !ownOrigin.startsWith("https://") ||
      parentURL.protocol !== "https:" || parentURL.origin !== parentOrigin ||
      new URL(exchangeURL, ownOrigin).origin !== ownOrigin) {
    throw new Error("Invalid iframe configuration");
  }
  const b64 = (bytes) => btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const frameID = b64(crypto.getRandomValues(new Uint8Array(16)));
  let verifier = b64(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const abort = new AbortController();
  let grant = "";
  let expiresAt = 0;
  let used = false;
  let closed = false;
  let timer;
  const send = (type, data = {}) => window.parent.postMessage({ v: 1, type, frame_id: frameID, ...data }, parentOrigin);
  const close = (reason = "closed") => {
    if (closed) return;
    closed = true;
    grant = "";
    verifier = "";
    clearTimeout(timer);
    abort.abort();
    window.removeEventListener("message", listener);
    send("authz.embed.closed", { reason });
    onClosed({ reason });
  };
  const request = async (path, options = {}) => {
    const url = new URL(path, ownOrigin);
    if (url.origin !== ownOrigin || !url.pathname.startsWith("/api/embed/")) {
      throw new Error("Embedded API boundary rejected");
    }
    if (closed || !grant || Date.now() >= expiresAt) {
      if (grant) close("expired");
      throw new Error("Embedded authorization unavailable");
    }
    const headers = new Headers(options.headers);
    headers.set("Authorization", `Embed ${grant}`);
    const response = await fetch(url, { ...options, headers, credentials: "omit",
      cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
      signal: AbortSignal.any([abort.signal, ...(options.signal ? [options.signal] : [])]) });
    if (response.status === 401) close("rejected");
    return response;
  };
  const listener = async (event) => {
    const data = event.data;
    if (closed || used || event.origin !== parentOrigin || event.source !== window.parent ||
        !data || data.v !== 1 || data.type !== "authz.embed.launch" || data.frame_id !== frameID ||
        typeof data.launch_code !== "string" ||
        !/^bt1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(data.launch_code)) return;
    used = true; // Never replay an exchange after failure or a lost response.
    try {
      const response = await fetch(new URL(exchangeURL, ownOrigin), {
        method: "POST", headers: { "Content-Type": "application/json" },
        credentials: "omit", cache: "no-store", redirect: "error",
        referrerPolicy: "no-referrer", signal: abort.signal,
        body: JSON.stringify({ launch_code: data.launch_code, code_verifier: verifier,
          frame_id: frameID, parent_origin: event.origin }),
      });
      verifier = "";
      if (!response.ok) throw new Error("Exchange rejected");
      const body = await response.json();
      if (closed) return;
      const deadline = Date.parse(body.expires_at);
      if (body.authorization_type !== "Embed" || typeof body.grant !== "string" ||
          !/^bt1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(body.grant) ||
          !Number.isFinite(deadline) || deadline <= Date.now() || deadline > Date.now() + 3600000) {
        throw new Error("Invalid exchange response");
      }
      grant = body.grant;
      expiresAt = deadline;
      timer = setTimeout(() => close("expired"), Math.max(0, deadline - Date.now()));
      send("authz.embed.authorized", { expires_at: body.expires_at });
      await onAuthorized({ request, expiresAt: body.expires_at });
    } catch {
      close("rejected"); // UI offers a fresh handshake; no automatic renewal.
    }
  };
  window.addEventListener("message", listener);
  send("authz.embed.ready", { code_challenge: challenge });
  return { request, close, frameID };
}
