// Every call a page makes to its servers through Oblivious HTTP, installed
// once over window.fetch so each caller is covered without knowing:
// Thumbprint's web installer (Consumers/POP-U-LIST/webapp/src/services/sealing.js)
// with its hosts and keys left to the caller. There is no fallback to plain
// requests for a sealed route.
//
// A route says which requests it takes and where they go:
//   {
//     match(url, headers, origin) -> boolean,  // url as the caller gave it
//     config,                                  // pinned key configuration (hex)
//     authority?,                              // host the sealed request names
//                                              //   (default: the target's hostname)
//     endpoint?,                               // where the ciphertext is posted (default "/ohttp")
//     textBody?,                               // label a bare string body text/plain, as fetch would
//   }
// The first route that matches wins; a request no route takes goes out plain.
// serverRoute, originRoute and hostRoute build the three kinds Thumbprint uses:
// the page's own server, the IDV enclave (sealed to its own key and relayed),
// and a voting relay on another host.
import { sealedFetch } from "./ohttp.js";

const LOCAL = new Set(["localhost", "127.0.0.1"]);

/**
 * The page's own server: requests under `prefix` to one of `hosts` (or to the
 * page's origin during local development), except `exclude` paths and edge
 * capabilities ("Authorization: Edge ..."), which go to their Workers plain.
 */
export function serverRoute({ hosts, prefix = "/api/", exclude = [], config, authority }) {
  const names = new Set(hosts.map((h) => String(h).toLowerCase()));
  return {
    config, authority, textBody: true,
    match(url, headers, origin) {
      let target;
      try { target = new URL(url, origin); } catch { return false; }
      const local = LOCAL.has(new URL(origin).hostname);
      const sameServer = target.origin === new URL(origin).origin && (local || names.has(target.hostname));
      if (!sameServer && !names.has(target.hostname)) return false;
      if (!target.pathname.startsWith(prefix)) return false;
      if (exclude.some((path) => target.pathname.startsWith(path))) return false;
      const authorization = headers?.Authorization ?? headers?.authorization ?? "";
      return !String(authorization).startsWith("Edge ");
    },
  };
}

/** Requests to one origin (scheme, host and port), e.g. the IDV enclave, relayed through `endpoint`. */
export function originRoute({ base, config, endpoint }) {
  const origin = (() => { try { return new URL(base).origin; } catch { return null; } })();
  return {
    config, endpoint,
    match(url) {
      if (!origin) return false;
      try { return new URL(url).origin === origin; } catch { return false; }
    },
  };
}

/** Requests to any of `hosts`, e.g. a voting relay reached through this server's gateway. */
export function hostRoute({ hosts, config, endpoint }) {
  const names = new Set(hosts.map((h) => String(h).toLowerCase()));
  return {
    config, endpoint, textBody: true,
    match(url, _headers, origin) {
      try { return names.has(new URL(url, origin).hostname); } catch { return false; }
    },
  };
}

/** The route that takes this request, or null. */
export function routeFor(routes, url, headers, origin) {
  return routes.find((route) => route.config && route.match(url, headers, origin)) ?? null;
}

const headerObject = (headers) => {
  if (!headers) return {};
  if (headers instanceof Headers) return Object.fromEntries(headers.entries());
  if (Array.isArray(headers)) return Object.fromEntries(headers);
  return { ...headers };
};

async function bodyBytes(body) {
  if (body == null) return null; // no body (a GET): sealed with an empty one
  if (typeof body === "string") return body;
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return new Uint8Array(body.buffer ?? body);
  if (body instanceof Blob) return new Uint8Array(await body.arrayBuffer());
  if (body instanceof URLSearchParams) return body.toString();
  return undefined; // FormData, streams: not sealable here
}

/** Replaces win.fetch with one that seals every request a route takes. Installs once per window. */
export function installSealedFetch({ routes = [] } = {}, win = window) {
  if (win.__sealedFetchInstalled) return;
  win.__sealedFetchInstalled = true;
  const plain = win.fetch.bind(win);
  win.fetch = async (input, init = {}) => {
    if (input instanceof Request) return plain(input, init);
    const url = String(input);
    const headers = headerObject(init.headers);
    const route = routeFor(routes, url, headers, win.location.origin);
    if (!route) return plain(input, init);
    const body = await bodyBytes(init.body);
    if (body === undefined) throw new Error("This request can't be sent sealed.");
    if (route.textBody && typeof init.body === "string" && !Object.keys(headers).some((h) => h.toLowerCase() === "content-type")) {
      headers["Content-Type"] = "text/plain;charset=UTF-8";
    }
    const target = new URL(url, win.location.origin);
    if (init.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    const sealed = sealedFetch(`${target.pathname}${target.search}`, { method: init.method || "GET", headers, body },
      { fetchImpl: plain, config: route.config, authority: route.authority || target.hostname, ...(route.endpoint ? { endpoint: route.endpoint } : {}) });
    if (!init.signal) return sealed;
    return new Promise((resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
      sealed.then(resolve, reject);
    });
  };
}
