// This module runs inside OUR page, whether opened directly or in an iframe.
// The embedding application only needs an iframe URL; no parent messaging,
// application credential, user session, or external backend is involved.
export function createSharedAccess({ shareKey, useShortCredentials = false,
  capabilities, exchangeURL = "/sharing/v1/exchanges" }) {
  const origin = window.location.origin;
  const isCredential = value => typeof value === "string" && /^bt1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(value);
  if (!origin.startsWith("https://") || !isCredential(shareKey) ||
      new URL(exchangeURL, origin).origin !== origin) throw new Error("Invalid share configuration");
  // Freeze the requested subset. UI code cannot silently widen future exchanges.
  const requested = capabilities === undefined ? undefined : structuredClone(capabilities);
  const abort = new AbortController();
  let shortCredential = "", renewAt = 0, inFlight, closed = false;
  const close = () => { closed = true; shareKey = ""; shortCredential = ""; abort.abort(); };
  const credential = async () => {
    if (closed) throw new Error("Share access closed");
    if (!useShortCredentials) return shareKey;
    if (shortCredential && Date.now() < renewAt) return shortCredential;
    if (!inFlight) {
      inFlight = (async () => {
        const response = await fetch(new URL(exchangeURL, origin), {
          method: "POST", headers: { "Content-Type": "application/json" },
          credentials: "omit", cache: "no-store", redirect: "error",
          referrerPolicy: "no-referrer", signal: abort.signal,
          body: JSON.stringify({ share_key: shareKey, capabilities: requested }),
        });
        if (!response.ok) throw new Error("Share exchange rejected");
        const body = await response.json(), expires = Date.parse(body.expires_at), remaining = expires - Date.now();
        if (closed || body.credential_type !== "Share" || !isCredential(body.credential) ||
            !Number.isFinite(remaining) || remaining <= 0 || remaining > 3600000) throw new Error("Invalid share exchange response");
        shortCredential = body.credential;
        renewAt = expires - Math.min(30000, remaining / 10);
        return shortCredential;
      })().finally(() => { inFlight = undefined; });
    }
    return inFlight;
  };
  const request = async (path, options = {}) => {
    const target = new URL(path, origin), method = (options.method ?? "GET").toUpperCase();
    if (target.origin !== origin || !target.pathname.startsWith("/api/shared/") ||
        !["GET", "HEAD"].includes(method)) throw new Error("Read-only share boundary rejected");
    const headers = new Headers(options.headers);
    headers.set("Authorization", `Share ${await credential()}`);
    if (closed) throw new Error("Share access closed");
    const response = await fetch(target, { ...options, method, headers,
      credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer",
      signal: AbortSignal.any([abort.signal, ...(options.signal ? [options.signal] : [])]) });
    // No fallback to user login or public access; UI decides how to display failure.
    if (response.status === 401) { shortCredential = ""; renewAt = 0; }
    return response;
  };
  return { request, close };
}
