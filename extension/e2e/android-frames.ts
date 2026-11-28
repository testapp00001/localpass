// Run with LOCALPASS_PROFILE=audit, LP_ANDROID_PACKAGE=app.localpass.audit, and LP_ADB_SERIAL set.
// Open the printed URLs in each browser under test. Use only dummy accounts in the audit vault.
import { adb, restoreAndroidState } from "./adb";

const primaryHost = "localhost";
const secondaryHost = "127.0.0.1";

function html(title: string, content: string): Response {
  return new Response(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  body { font: 16px system-ui; }
  label { display: block; margin: .5rem 0; }
  input { font: inherit; }
  iframe { width: 100%; height: 14rem; box-sizing: border-box; }
</style>
<h1>${title}</h1>
${content}
</html>`, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}

const login = `<form method="post" action="/submitted">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button type="submit">Sign in</button>
</form>`;

const server = Bun.serve({
  hostname: secondaryHost,
  port: 0,
  fetch(request, server) {
    const { hostname, pathname } = new URL(request.url);
    if (hostname !== primaryHost && hostname !== secondaryHost) {
      return new Response(null, { status: 400 });
    }
    if (request.method === "POST" && pathname === "/submitted") {
      return html("Signed in", '<p>Test form submitted.</p><a href="/">Return to the fixture</a>');
    }
    if (request.method !== "GET") return new Response(null, { status: 405 });

    const otherHost = hostname === primaryHost ? secondaryHost : primaryHost;
    const otherOrigin = `http://${otherHost}:${server.port}`;
    const sameOriginFrame = '<iframe title="Same-origin login" src="/login"></iframe>';
    const crossOriginFrame = `<iframe title="Cross-origin login" src="${otherOrigin}/login"></iframe>`;
    switch (pathname) {
      case "/":
        return html("Android autofill fixture", `<ul>
  <li><a href="/login">Top-level login on ${hostname}</a></li>
  <li><a href="${otherOrigin}/login">Top-level login on ${otherHost}</a></li>
  <li><a href="/same-origin">Same-origin frame</a></li>
  <li><a href="/cross-origin">Cross-origin frame</a></li>
  <li><a href="/both">Top-level login and cross-origin frame</a></li>
</ul>`);
      case "/login":
        return html(`Login on ${hostname}`, login);
      case "/same-origin":
        return html(`Same-origin frame on ${hostname}`, sameOriginFrame);
      case "/cross-origin":
        return html(`Cross-origin frame on ${hostname}`, crossOriginFrame);
      case "/both":
        return html(`Top-level login on ${hostname}`, `${login}${crossOriginFrame}`);
      default:
        return new Response(null, { status: 404 });
    }
  },
});

try {
  const port = `tcp:${server.port}`;
  adb("reverse", port, port);
  console.log(`Open http://${primaryHost}:${server.port}/ or http://${secondaryHost}:${server.port}/ on the selected Android device.`);
  console.log("Press Ctrl+C to stop the fixture and restore the ADB port mapping.");
} catch (error) {
  server.stop(true);
  restoreAndroidState();
  throw error;
}
