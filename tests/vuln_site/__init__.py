"""A deliberately (in)secure local site, used only to test `rea secscan`.

It binds to 127.0.0.1 and exists so the active security checks have a safe,
self-owned target: never point rea's security scanner at anything else.

Two modes:
* "vuln": no security headers, an insecure cookie, a version banner, a POST
  form with no CSRF token, risky HTTP methods, TRACE enabled, and a verbose
  (stack-trace) error page for unknown paths.
* "secure": the same pages done correctly, to check the scanner does NOT raise
  findings when things are configured well (a false-positive guard).

Run by hand:  python -m tests.vuln_site [vuln|secure] [port]
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# Injectable endpoints are linked from the home page so the scanner can discover them.
LINKS = (
    '<a href="/search?q=hello">search</a> '
    '<a href="/item?id=1">item</a> '
    '<a href="/blind?id=1">blind</a> '
    '<a href="/file?name=readme.txt">file</a> '
    '<a href="/ping?host=localhost">ping</a> '
    '<a href="/greet?name=sam">greet</a> '
    '<a href="/go?next=/home">go</a> '
    '<a href="/setlang?lang=en">lang</a>'
)

VULN_FORM = f"""<form method="post" action="/comment">
  <input type="text" name="comment"><button>Send</button>
</form>
<p>{LINKS}</p>"""

SECURE_FORM = f"""<form method="post" action="/comment">
  <input type="hidden" name="csrf_token" value="MASKED-IN-A-REAL-APP">
  <input type="text" name="comment"><button>Send</button>
</form>
<p>{LINKS}</p>"""

# A fake /etc/passwd line, returned by the vulnerable /file endpoint on traversal.
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
SQL_ERROR = (
    "SQLSTATE[42000]: Syntax error or access violation: 1064 "
    "You have an error in your SQL syntax near \"''\" at line 1"
)

TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/srv/app/views.py", line 42, in handle\n'
    "    raise KeyError(user_input)\n"
    "KeyError: 'rea-does-not-exist'\n"
)

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


def _page(title: str, form: str) -> bytes:
    return (
        f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{title}</title></head>"
        f"<body><h1>{title}</h1>{form}</body></html>"
    ).encode()


class _Handler(BaseHTTPRequestHandler):
    mode = "vuln"
    # The Server header. BaseHTTPServer would otherwise leak "Python/3.x"; we set
    # it explicitly so "vuln" discloses a version and "secure" discloses nothing.
    server_version = "VulnDemo/1.0"
    sys_version = ""

    def log_message(self, *args: object) -> None:  # keep tests quiet
        pass

    def _secure(self) -> bool:
        return self.mode == "secure" or self.path.startswith("/secure")

    def _send(self, status: int, body: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if self._secure():
            for k, v in SECURE_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Set-Cookie", "sid=x; Path=/; HttpOnly; SameSite=Lax")
        else:
            self.send_header("X-Powered-By", "PHP/5.4.1")
            self.send_header("Set-Cookie", "session=supersecretvalue; Path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _query(self, name: str, default: str = "") -> str:
        qs = parse_qs(urlsplit(self.path).query)
        return qs.get(name, [default])[0]

    def do_GET(self) -> None:
        route = urlsplit(self.path).path.rstrip("/")
        if route in ("", "/secure"):
            form = SECURE_FORM if self._secure() else VULN_FORM
            self._send(200, _page("Demo", form))
        elif route == "/search":
            self._search()
        elif route == "/item":
            self._item()
        elif route == "/blind":
            self._blind()
        elif route == "/file":
            self._file()
        elif route == "/ping":
            self._ping()
        elif route == "/greet":
            self._greet()
        elif route == "/go":
            self._go()
        elif route == "/setlang":
            self._setlang()
        elif self._secure():
            self._send(404, _page("Not found", "<p>The page was not found.</p>"))
        else:
            self._send(404, f"<pre>{TRACEBACK}</pre>".encode())

    def _search(self) -> None:
        q = self._query("q")
        # Vulnerable: reflect the query raw. Secure: escape it.
        shown = escape(q) if self._secure() else q
        self._send(200, _page("Search", f"<p>Results for: {shown}</p>"))

    def _item(self) -> None:
        raw = self._query("id")
        if self._secure():
            self._send(200, _page("Item", "<p>Item: Widget</p>"))  # parameterised, opaque id
            return
        if raw.count("'") % 2 == 1:  # an unbalanced quote breaks the fake query
            self._send(500, f"<pre>{SQL_ERROR}</pre>".encode())
            return
        false_marker = "1=2" in raw or "'2'='1" in raw or "'a'='b" in raw
        if false_marker:
            self._send(200, _page("Item", "<p>No item found.</p>"))
        else:
            self._send(200, _page("Item", "<p>Item: Widget (id accepted)</p>"))

    def _blind(self) -> None:
        # Blind/boolean SQLi: never errors, but a false condition changes the page.
        raw = self._query("id")
        if self._secure():
            self._send(200, _page("Blind", "<p>Record: Widget</p>"))
            return
        false_marker = "'='2" in raw or "1=2" in raw  # the "false" boolean payload
        body = "<p>No record.</p>" if false_marker else "<p>Record: Widget</p>"
        self._send(200, _page("Blind", body))

    def _file(self) -> None:
        name = self._query("name")
        traversal = "../" in name or "..\\" in name or "etc/passwd" in name or "win.ini" in name
        if not self._secure() and traversal:
            self._send(200, f"<pre>{PASSWD}</pre>".encode())
            return
        safe = name.replace("../", "").replace("..\\", "").split("/")[-1]
        self._send(200, _page("File", f"<p>File: {escape(safe)}</p>"))

    def _ping(self) -> None:
        # Command injection: vuln mode "runs" the host; an injected `echo X` prints X.
        host = self._query("host")
        if self._secure():
            self._send(200, _page("Ping", f"<p>Pinging {escape(host)}…</p>"))
            return
        # Simulate a shell: an injected `echo $((a*b))` is evaluated and printed.
        # The host is escaped in the body, so this is a command-injection vector only.
        m = re.search(r"echo\s+\$\(\(\s*(\d+)\s*\*\s*(\d+)\s*\)\)", host)
        extra = f"\n{int(m.group(1)) * int(m.group(2))}" if m else ""
        self._send(200, f"<pre>PING {escape(host)}{extra}</pre>".encode())

    def _greet(self) -> None:
        # SSTI: vuln mode evaluates a {{a*b}} / ${a*b} / #{a*b} expression in the name.
        name = self._query("name")
        if self._secure():
            self._send(200, _page("Greet", f"<p>Hello, {escape(name)}</p>"))
            return
        rendered = re.sub(
            r"(?:\{\{|\$\{|#\{)\s*(\d+)\s*\*\s*(\d+)\s*(?:\}\}|\})",
            lambda m: str(int(m.group(1)) * int(m.group(2))),
            name,
        )
        # Escape the rendered output, so this is a template-injection vector only, not XSS.
        self._send(200, f"<p>Hello, {escape(rendered)}</p>".encode())

    def _go(self) -> None:
        # Open redirect: vuln mode redirects anywhere; secure mode only to local paths.
        # CRLF is stripped here in both modes, so this endpoint is only an open-redirect vector.
        nxt = self._query("next").replace("\r", "").replace("\n", "")
        if self._secure() and not nxt.startswith("/"):
            self._send(400, _page("Go", "<p>Only local redirects allowed.</p>"))
            return
        self._send(302, b"", extra={"Location": nxt})

    def _setlang(self) -> None:
        # CRLF/header injection: vuln mode reflects the value into a header, newlines and all.
        lang = self._query("lang")
        extra: dict[str, str] = {}
        if self._secure():
            extra["Content-Language"] = lang.replace("\r", "").replace("\n", "")
        else:
            # Simulate a naive app: split on CRLF and add any injected header lines.
            parts = lang.split("\n")
            extra["Content-Language"] = parts[0].strip("\r")
            for line in parts[1:]:
                line = line.strip("\r")
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.strip():
                        extra[k.strip()] = v.strip()
        self._send(200, _page("Lang", f"<p>Language set to {escape(lang[:20])}</p>"), extra=extra)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        allow = "GET, POST, OPTIONS" if self._secure() else "GET, POST, PUT, DELETE, TRACE, OPTIONS"
        self._send(204, b"", extra={"Allow": allow})

    def do_TRACE(self) -> None:
        if self._secure():
            self._send(405, b"Method Not Allowed")
            return
        echo = f"TRACE {self.path} {self.request_version}\r\nHost: {self.headers.get('Host', '')}"
        self._send(200, echo.encode(), extra={"Content-Type": "message/http"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(length)
        self._send(200, _page("Thanks", "<p>Received.</p>"))


@dataclass
class VulnSite:
    server: ThreadingHTTPServer
    thread: threading.Thread
    port: int

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def start_target_site(mode: str = "vuln", port: int = 0) -> VulnSite:
    banner = "VulnDemo/1.0" if mode == "vuln" else "secure"
    handler = type("_H", (_Handler,), {"mode": mode, "server_version": banner})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    actual = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return VulnSite(server, thread, actual)
