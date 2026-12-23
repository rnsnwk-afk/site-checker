import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import sitecheck

HEAD = '<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="description" content="о чём"><title>{}</title></head><h1>х</h1>'
PAGES = {
    "/": HEAD.format("Главная") + '<svg><title>знак</title></svg><a href="/a#x">a</a><a href="a">a</a><a href="/нет?q=ы">битая</a><a href="mailto:x@y.z">m</a><img src="/pic.png"><img src="/no.png" alt=""><a href="/move">m</a><a href="/loop">l</a><a href="/secret/x">s</a><a href="/closed">c</a><a href="http://[bad">b</a><a href="/nohead">n</a>',
    "/a": '<title>Главная</title><a href="/">назад</a>',
    "/new": HEAD.format("Новая"),
    "/robots.txt": "User-agent: *\nDisallow: /secret/",
}


class Site(BaseHTTPRequestHandler):
    log = []

    def reply(self, code, body="", kind="text/html; charset=utf-8", **headers):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        for k, v in headers.items():
            self.send_header(k, v)
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        self.log.append((self.command, self.path))
        if self.path in PAGES:
            self.reply(200, PAGES[self.path], "text/plain" if self.path == "/robots.txt" else "text/html; charset=utf-8")
        elif self.path == "/pic.png":
            self.reply(501 if self.command == "HEAD" else 200, "png", "image/png")
        elif self.path == "/move":
            self.reply(301, Location="/new")
        elif self.path == "/loop":
            self.reply(302, Location="/loop")
        elif self.path == "/closed":
            self.reply(403)
        elif self.path == "/nohead":
            self.reply(200, HEAD.format("Ещё"))
        else:
            self.reply(404)

    do_HEAD = do_GET

    def log_message(self, *a):
        pass


class Crawl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/"
        Site.log.clear()
        cls.report = sitecheck.crawl(cls.url, client=sitecheck.Client(5, 0))
        cls.requests = list(Site.log)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_broken(self):
        found = {a.url.removeprefix(self.url): a.reason for a in self.report.broken()}
        self.assertEqual(set(found), {"%D0%BD%D0%B5%D1%82?q=%D1%8B", "no.png", "loop", "http://[bad"})
        self.assertEqual(found["loop"], "перенаправления по кругу")

    def test_source_of_link(self):
        self.assertEqual(self.report.found_on[self.url + "no.png"], [self.url])

    def test_each_address_once(self):
        gets = [path for method, path in self.requests if method == "GET"]
        self.assertEqual(gets.count("/a"), 1)

    def test_robots(self):
        self.assertNotIn("/secret/x", [p for _, p in self.requests])
        self.assertEqual(self.report.skipped, 1)

    def test_notes(self):
        notes = {t: urls for t, _, urls in self.report.notes()}
        self.assertEqual(set(notes["Одинаковый title"]), {self.url, self.url + "a"})
        self.assertEqual(notes["Картинки без alt"], [self.url])
        self.assertEqual(notes["Нет описания description"], [self.url + "a"])

    def test_page_limit(self):
        self.assertEqual(len(sitecheck.crawl(self.url, 2, client=sitecheck.Client(5, 0)).pages), 2)

    def test_command(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as out:
            for name in ("r.json", "r.html"):
                self.assertEqual(sitecheck.main([self.url, "--delay", "0", "-o", f"{tmp}/{name}"]), 1)
            self.assertEqual(len(json.loads(Path(tmp, "r.json").read_text(encoding="utf-8"))["broken"]), 4)
            self.assertIn("/нет?q=ы", Path(tmp, "r.html").read_text(encoding="utf-8"))
        self.assertIn("Не открываются: 4", out.getvalue())


class Units(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(sitecheck.normal("HTTPS://Пример.РФ:443/путь а#x"), "https://xn--e1afmkfd.xn--p1ai/%D0%BF%D1%83%D1%82%D1%8C%20%D0%B0")
        self.assertEqual(sitecheck.normal("http://a.b/%20x?a=1&b=%D1%8B"), "http://a.b/%20x?a=1&b=%D1%8B")

    def test_report_escapes(self):
        r = sitecheck.Report("https://a.b/", [sitecheck.Answer("https://a.b/", 200, final="https://a.b/")], {"x": sitecheck.Answer("https://a.b/<script>", error="<img>")})
        self.assertNotRegex(sitecheck.to_html(r), r"<script>|<img>")


if __name__ == "__main__":
    unittest.main()
