// Runs on external application A. requestLaunch calls A's own authenticated
// backend, which applies business policy and authenticates to B server-to-server.
export function attachEmbeddedFrame({ iframe, iframeOrigin, frameURL, requestLaunch,
  onAuthorized = () => {}, onClosed = () => {} }) {
  const origin = new URL(iframeOrigin);
  if (origin.protocol !== "https:" || origin.origin !== iframeOrigin ||
      new URL(frameURL).origin !== iframeOrigin || typeof requestLaunch !== "function") {
    throw new Error("Invalid embedded application configuration");
  }
  let frameID = "";
  let stopped = false;
  const seen = new Set();
  const listener = async (event) => {
    if (stopped || event.origin !== iframeOrigin || event.source !== iframe.contentWindow) return;
    const data = event.data;
    if (!data || data.v !== 1 || typeof data.frame_id !== "string") return;
    if (data.type === "authz.embed.ready") {
      if (!/^[A-Za-z0-9_-]{22}$/.test(data.frame_id) ||
          !/^[A-Za-z0-9_-]{43}$/.test(data.code_challenge) || seen.has(data.frame_id)) return;
      // Bound outstanding page instances; a new attach is required after this.
      if (seen.size >= 64) return;
      seen.add(data.frame_id);
      frameID = data.frame_id;
      try {
        const launch = await requestLaunch({ frame_id: data.frame_id,
          code_challenge: data.code_challenge, parent_origin: window.location.origin });
        // Navigation during the request must not deliver an old code to a new frame.
        if (stopped || frameID !== data.frame_id) return;
        if (!launch || typeof launch.launch_code !== "string" ||
            !/^bt1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(launch.launch_code)) {
          throw new Error("Invalid launch response");
        }
        iframe.contentWindow.postMessage({ v: 1, type: "authz.embed.launch",
          frame_id: frameID, launch_code: launch.launch_code }, iframeOrigin);
      } catch {
        if (!stopped && frameID === data.frame_id) onClosed({ reason: "rejected", frameID });
      }
    } else if (data.frame_id === frameID && data.type === "authz.embed.authorized") {
      onAuthorized({ frameID, expiresAt: data.expires_at });
    } else if (data.frame_id === frameID && data.type === "authz.embed.closed") {
      onClosed({ frameID, reason: data.reason });
    }
  };
  // Install before navigation, so a fast frame cannot race its ready message.
  window.addEventListener("message", listener);
  iframe.src = frameURL;
  return () => {
    stopped = true;
    window.removeEventListener("message", listener);
    seen.clear();
    // A's host separately revokes the saved launch_id when access should end.
  };
}
