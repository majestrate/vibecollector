const APP_ROUTES = ["/credentials", "/callback", "/reputation", "/talkers", "/traffic", "/globe", "/flows", "/map", "/asn", "/dns"];

function metaBase(): string | null {
  if (typeof document === "undefined") return null;
  const el = document.querySelector('meta[name="vc-base"]');
  if (!el) return null;
  const content = el.getAttribute("content");
  if (content === null) return null;
  if (content === "" || content === "/") return "";
  return content.endsWith("/") ? content.slice(0, -1) : content;
}

/**
 * pageBase is the directory this page is mounted in.
 * pathname is window.location.pathname.
 * When index.html includes <meta name="vc-base">, that server-provided mount
 * path is preferred so unknown routes and nested paths do not corrupt it.
 * Otherwise a known shell route or /index.html is removed from the end.
 */
export function pageBase(pathname: string): string {
  const fromMeta = metaBase();
  if (fromMeta !== null) return fromMeta;
  let path = pathname || "/";
  const q = path.indexOf("?");
  if (q >= 0) path = path.slice(0, q);
  const hash = path.indexOf("#");
  if (hash >= 0) path = path.slice(0, hash);
  if (path.endsWith("/index.html")) path = path.slice(0, -"/index.html".length);
  if (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
  for (const route of APP_ROUTES) {
    if (path === route) return "";
    if (path.endsWith(route)) {
      const prefix = path.slice(0, -route.length);
      if (prefix.startsWith("/") && !prefix.endsWith("/")) return prefix;
    }
  }
  if (path === "" || path === "/") return "";
  return path;
}

/**
 * appPath is pathname with the mount directory removed.
 * /app/flows becomes /flows. A page at the site root is unchanged.
 */
export function appPath(pathname: string): string {
  const base = pageBase(pathname);
  if (base === "") return pathname === "" ? "/" : pathname;
  if (pathname === base || pathname === base + "/") return "/";
  if (pathname.startsWith(base + "/")) return pathname.slice(base.length);
  return pathname;
}

/**
 * rooted joins route onto the directory of the current page.
 * route is an absolute path such as /oauth/token.
 * A page at /app/flows yields /app/oauth/token.
 * With no window, route is returned unchanged.
 */
export function rooted(route: string): string {
  const path = route.startsWith("/") ? route : "/" + route;
  if (typeof window === "undefined") return path;
  const base = pageBase(window.location.pathname || "/");
  return base === "" ? path : base + path;
}
