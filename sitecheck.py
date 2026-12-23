#!/usr/bin/env python3
"""Проверяет сайт: битые ссылки и картинки, скорость, заголовки, сертификат. Отчёт в HTML."""
from __future__ import annotations

import argparse
import html
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import urllib.robotparser
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from threading import Lock
from urllib.parse import quote, unquote, urldefrag, urljoin, urlsplit, urlunsplit

AGENT = "Mozilla/5.0 (compatible; sitecheck/1.0)"
LIMIT = 5 << 20
# сайт жив, но не пускает роботов: битой такая ссылка не считается
CLOSED = {401, 403, 405, 406, 429, 451, 503, 999}


def normal(url: str) -> str:
    """Единый вид адреса: без якоря, домен в punycode, кириллица в пути закодирована."""
    s = urlsplit(urldefrag(url.strip())[0])
    host = (s.hostname or "").lower()
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        pass
    if ":" in host:
        host = f"[{host}]"
    port = s.port
    if port and port != {"http": 80, "https": 443}.get(s.scheme.lower()):
        host += f":{port}"
    safe = "/%:@!$&'()*+,;=~-._"
    return urlunsplit((s.scheme.lower(), host, quote(s.path or "/", safe=safe), quote(s.query, safe=safe + "?"), ""))


class Page(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base, self.title, self.description, self.h1, self.lang = base, "", "", 0, ""
        self.links: list[tuple[str, str]] = []
        self.no_alt, self.noindex, self.viewport, self._in_title, self._svg = 0, False, False, False, 0

    def add(self, url, kind):
        if not url or url.strip().lower().startswith(("mailto:", "tel:", "javascript:", "data:", "#", "tg:", "whatsapp:", "blob:", "about:")):
            return
        try:
            full = normal(urljoin(self.base, url.strip()))
        except ValueError:
            self.links.append((url.strip(), "bad"))
            return
        if full.startswith(("http://", "https://")):
            self.links.append((full, kind))

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "svg":
            self._svg += 1
        elif tag == "html":
            self.lang = a.get("lang", "")
        elif tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag == "title" and not self._svg:
            self._in_title = True
        elif tag == "h1":
            self.h1 += 1
        elif tag == "meta":
            name = a.get("name", "").lower()
            if name == "description":
                self.description = a.get("content", "").strip()
            elif name == "robots" and "noindex" in a.get("content", "").lower():
                self.noindex = True
            elif name == "viewport":
                self.viewport = True
        elif tag == "a":
            self.add(a.get("href"), "link")
        elif tag == "img":
            self.no_alt += "alt" not in a
            self.add(a.get("src"), "image")
        elif tag in ("script", "iframe", "source", "video", "audio"):
            self.add(a.get("src"), "file")
        elif tag == "link" and {"stylesheet", "icon", "manifest", "apple-touch-icon"} & set(a.get("rel", "").lower().split()):
            self.add(a.get("href"), "file")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "svg" and self._svg:
            self._svg -= 1

    def handle_data(self, data):
        if self._in_title:
            self.title += data


@dataclass
class Answer:
    url: str
    status: int = 0
    error: str = ""
    seconds: float = 0.0
    size: int = 0
    final: str = ""
    hops: int = 0
    page: Page | None = field(default=None, repr=False)

    @property
    def broken(self) -> bool:
        return bool(self.error) or (self.status >= 400 and self.status not in CLOSED)

    @property
    def reason(self) -> str:
        return self.error or {404: "404, страницы нет", 410: "410, страница удалена", 500: "500, ошибка сервера", 502: "502, сервер не отвечает"}.get(self.status, str(self.status))


class Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 10

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, normal(newurl))
        if new:
            new.hops = getattr(req, "hops", 0) + 1
        return new


def explain(e: Exception) -> str:
    reason = getattr(e, "reason", e)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return f"сертификат не принят: {reason.verify_message}"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "не ответил вовремя"
    if isinstance(reason, socket.gaierror):
        return "домен не найден"
    if isinstance(reason, ConnectionRefusedError):
        return "соединение отклонено"
    if isinstance(reason, ConnectionResetError):
        return "соединение оборвано"
    return str(reason) or type(e).__name__


class Client:
    def __init__(self, timeout: float = 15, delay: float = 0.1):
        self.timeout, self.delay = timeout, delay
        self.next, self.lock = defaultdict(float), Lock()
        self.opener = urllib.request.build_opener(Redirects)

    def pause(self, url: str) -> None:
        """Не чаще одного запроса в delay секунд к одному домену."""
        host = urlsplit(url).netloc
        with self.lock:
            at = max(time.monotonic(), self.next[host])
            self.next[host] = at + self.delay
        time.sleep(max(0, at - time.monotonic()))

    def get(self, url: str, parse: bool, method: str = "GET") -> Answer:
        answer = Answer(url)
        self.pause(url)
        request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "text/html,*/*;q=0.8", "Accept-Language": "ru,en;q=0.7"}, method=method)
        started = time.monotonic()
        try:
            try:
                response = self.opener.open(request, timeout=self.timeout)
            except urllib.error.HTTPError as e:
                response = e
            with response:
                answer.status = response.status
                if answer.status in (301, 302, 303, 307, 308):
                    answer.error = "перенаправления по кругу" if response.headers.get("Location") else "перенаправление в никуда"
                answer.final = normal(response.url)
                answer.hops = getattr(request, "hops", 0) if response.url == url else 1
                kind = response.headers.get_content_type()
                body = response.read(LIMIT) if parse and kind in ("text/html", "application/xhtml+xml") else b""
                answer.seconds = time.monotonic() - started
                answer.size = len(body) or int(response.headers.get("Content-Length") or 0)
                if body and answer.status < 400:
                    charset = response.headers.get_content_charset() or (m[1].decode() if (m := re.search(rb"charset=[\"']?([\w-]+)", body[:2048])) else "utf-8")
                    try:
                        text = body.decode(charset, "replace")
                    except LookupError:
                        text = body.decode("utf-8", "replace")
                    answer.page = Page(response.url)
                    answer.page.feed(text)
        except Exception as e:  # noqa: BLE001 любой сбой сети становится строкой отчёта
            answer.error, answer.seconds = explain(e), time.monotonic() - started
        return answer

    def exists(self, url: str) -> Answer:
        """Для чужих ссылок и файлов хватает заголовков; кто не понимает HEAD, получает GET."""
        answer = self.get(url, False, "HEAD")
        return self.get(url, False) if answer.error or answer.status >= 400 else answer


@dataclass
class Report:
    start: str
    pages: list[Answer] = field(default_factory=list)
    others: dict[str, Answer] = field(default_factory=dict)
    found_on: dict[str, list[str]] = field(default_factory=dict)
    skipped: int = 0
    certificate_days: int | None = None
    seconds: float = 0.0

    def broken(self) -> list[Answer]:
        return [a for a in [*self.pages, *self.others.values()] if a.broken]

    def notes(self) -> list[tuple[str, str, list[str]]]:
        """(что не так, зачем чинить, адреса страниц)"""
        good, titles = [p for p in self.pages if p.page], defaultdict(list)
        for p in good:
            titles[" ".join(p.page.title.split())].append(p.url)
        same = [u for t, urls in titles.items() if t and len(urls) > 1 for u in urls]
        secure = [p.url for p in good if p.final.startswith("https:") and any(u.startswith("http:") and k in ("image", "file") for u, k in p.page.links)]
        rules = [
            ("Нет заголовка title", "Поисковик сам придумает название страницы в выдаче", titles.get("", [])),
            ("Одинаковый title", "Страницы мешают друг другу в поиске", same),
            ("Нет описания description", "В выдаче под ссылкой окажется случайный кусок текста", [p.url for p in good if not p.page.description]),
            ("Нет заголовка h1", "Непонятно, о чём страница", [p.url for p in good if not p.page.h1]),
            ("Картинки без alt", "Их не видят поиск и программы чтения с экрана", [p.url for p in good if p.page.no_alt]),
            ("Не настроена под телефон", "Нет тега viewport, на телефоне страница будет мелкой", [p.url for p in good if not p.page.viewport]),
            ("Закрыта от поиска", "Стоит noindex. Проверьте, что так и задумано", [p.url for p in good if p.page.noindex]),
            ("Файлы по http на https-странице", "Браузер их заблокирует", secure),
            ("Медленный ответ, больше 2 секунд", "Посетители уходят, не дождавшись", [p.url for p in self.pages if p.seconds > 2 and not p.broken]),
        ]
        return [r for r in rules if r[2]]


def certificate_days(url: str, timeout: float = 10) -> int | None:
    s = urlsplit(url)
    if s.scheme != "https":
        return None
    try:
        with socket.create_connection((s.hostname, s.port or 443), timeout) as raw, ssl.create_default_context().wrap_socket(raw, server_hostname=s.hostname) as tls:
            end = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
        return int((end - time.time()) // 86400)
    except (OSError, KeyError, ValueError):
        return None


def site_key(url: str) -> str:
    return (urlsplit(url).netloc or "").removeprefix("www.")


def crawl(start: str, max_pages: int = 200, workers: int = 6, external: bool = True, client: Client | None = None, progress=lambda done, left: None) -> Report:
    began, client, start = time.monotonic(), client or Client(), normal(start)
    report = Report(start, certificate_days=certificate_days(start))
    robots = urllib.robotparser.RobotFileParser()
    try:
        with client.opener.open(urllib.request.Request(urljoin(start, "/robots.txt"), headers={"User-Agent": AGENT}), timeout=client.timeout) as r:
            robots.parse(r.read(1 << 19).decode("utf-8", "replace").splitlines())
    except (OSError, ValueError):
        robots.allow_all = True
    first = client.get(start, True)
    home, seen, found = {site_key(start), site_key(first.final or start)}, {start}, defaultdict(list)
    if first.final:
        seen.add(first.final)
    root = first.final or start
    folder = root[: root.rfind("/") + 1]

    def inside(url):
        return site_key(url) in home and url.split("://")[-1].startswith(folder.split("://")[-1])

    with ThreadPoolExecutor(workers) as pool:
        active, pages = {}, 1

        def accept(answer: Answer, is_page: bool):
            nonlocal pages
            if not is_page or (report.pages and not answer.page and not answer.broken):  # ссылка вела на файл, а не на страницу
                report.others[answer.url] = answer
                return
            report.pages.append(answer)
            if not answer.page or not (site_key(answer.final) in home):
                return
            for url, kind in dict.fromkeys(answer.page.links):
                if answer.url not in found[url]:
                    found[url].append(answer.url)
                if url in seen:
                    continue
                seen.add(url)
                if kind == "bad":
                    report.others[url] = Answer(url, error="адрес записан с ошибкой")
                elif kind == "link" and inside(url):
                    if pages >= max_pages or not robots.can_fetch(AGENT, url):
                        report.skipped += 1
                    else:
                        pages += 1
                        active[pool.submit(client.get, url, True)] = True
                elif external or site_key(url) in home:
                    active[pool.submit(client.exists, url)] = False

        accept(first, True)
        while active:
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for job in done:
                accept(job.result(), active.pop(job))
            progress(len(report.pages) + len(report.others), len(active))
    report.found_on, report.seconds = dict(found), time.monotonic() - began
    return report


CSS = """*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,sans-serif;color:#14181f;background:#fff}header{background:var(--c);color:#fff;padding:36px 24px 30px}header>div{max-width:992px;margin:auto}main{max-width:1040px;margin:auto}main{padding:12px 24px 60px}h1{font-size:clamp(30px,6vw,54px);line-height:1.05;letter-spacing:-.03em;margin:0 0 6px;overflow-wrap:anywhere}h2{font-size:24px;letter-spacing:-.02em;margin:44px 0 6px}p{margin:0 0 14px;max-width:70ch}.n{display:flex;flex-wrap:wrap;gap:14px 44px;margin-top:26px}.n b{display:block;font-size:34px;line-height:1.1;letter-spacing:-.03em}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px 14px 10px 0;border-bottom:1px solid #d9dee6;vertical-align:top;overflow-wrap:anywhere}th{font-weight:500;color:#59626f;white-space:nowrap}td.r,th.r{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}a{color:#1746c9}.e{color:#b3200e;font-weight:600}details{border-bottom:1px solid #d9dee6}summary{cursor:pointer;padding:13px 0;font-weight:600}summary span{font-weight:400;color:#59626f}details ul{margin:0 0 16px;padding-left:22px;overflow-wrap:anywhere}.s{overflow-x:auto}@media(prefers-color-scheme:dark){body{background:#12151a;color:#e9edf3}a{color:#92b1ff}td,th,details{border-color:#2f3641}th,summary span{color:#a3adbb}.e{color:#ff9d8c}}@media(max-width:600px){header,main{padding-left:16px;padding-right:16px}.b tr{display:block;padding:14px 0;border-bottom:1px solid #8886}.b tr:first-child{display:none}.b td{display:block;border:0;padding:0 0 4px}.b td:last-child::before{content:"Ссылка стоит на: ";color:#808a97}}"""


def show(url: str) -> str:
    """Адрес для людей: кириллица вместо процентов."""
    try:
        s = urlsplit(url)
        host = s.netloc.encode().decode("idna")
    except ValueError:  # сюда же попадает UnicodeError
        return html.escape(url)
    return html.escape(unquote(urlunsplit((s.scheme, host, s.path, s.query, ""))))


def link(url: str) -> str:
    return f'<a href="{html.escape(url)}" rel="noreferrer">{show(url)}</a>' if url.startswith("http") else html.escape(url)


def to_html(r: Report) -> str:
    broken, notes = r.broken(), r.notes()
    live = [p for p in r.pages if not p.broken]
    middle = sorted(p.seconds for p in live)[len(live) // 2] if live else 0
    color = "#b3200e" if broken else "#8a5300" if notes or (r.certificate_days is not None and r.certificate_days < 21) else "#0b6b45"
    sec = lambda x: f"{x:.2f} с".replace(".", ",")
    out = [f'<!DOCTYPE html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Проверка {show(r.start)}</title><style>:root{{color-scheme:light dark;--c:{color}}}{CSS}</style><header><div><h1>{show(r.start).split('/')[2]}</h1><p>{"Есть битые ссылки" if broken else "Битых ссылок нет"}. Проверено {datetime.now():%d.%m.%Y в %H:%M}</p><div class="n"><div><b>{len(r.pages)}</b>страниц</div><div><b>{len(r.others)}</b>файлов и внешних ссылок</div><div><b>{len(broken)}</b>не открываются</div><div><b>{sec(middle)}</b>обычный ответ</div>{f"<div><b>{r.certificate_days}</b>дней до конца сертификата</div>" if r.certificate_days is not None else ""}</div></div></header><main>']
    if broken:
        rows = "".join(f'<tr><td>{link(a.url)}</td><td class="e">{html.escape(a.reason)}</td><td>{"<br>".join(link(u) for u in r.found_on.get(a.url, [])[:5])}</td></tr>' for a in broken)
        out.append(f'<h2>Не открывается</h2><div class="s"><table class="b"><tr><th>Адрес</th><th>Причина</th><th>Где стоит ссылка</th></tr>{rows}</table></div>')
    if notes:
        out.append("<h2>Что улучшить</h2>" + "".join(f'<details><summary>{t}: {len(u)} <span>{why}</span></summary><ul>{"".join(f"<li>{link(x)}</li>" for x in u)}</ul></details>' for t, why, u in notes))
    if r.skipped:
        out.append(f"<p>Не проверено страниц: {r.skipped}. Они сверх заданного числа или закрыты в robots.txt.</p>")
    rows = "".join(f'<tr><td>{link(p.url)}</td><td class="r">{p.status or "нет"}</td><td class="r">{sec(p.seconds)}</td><td class="r">{p.size // 1024} КБ</td></tr>' for p in sorted(r.pages, key=lambda p: -p.seconds))
    out.append(f'<h2>Страницы</h2><p>Сначала самые медленные.</p><div class="s"><table><tr><th>Адрес</th><th class="r">Ответ</th><th class="r">Время</th><th class="r">Размер</th></tr>{rows}</table></div></main></html>')
    return "".join(out)


def to_json(r: Report) -> str:
    return json.dumps({"start": r.start, "checked": datetime.now(timezone.utc).isoformat(timespec="seconds"), "certificate_days": r.certificate_days, "skipped": r.skipped, "broken": [row(a) | {"found_on": r.found_on.get(a.url, [])} for a in r.broken()], "notes": [{"title": t, "pages": u} for t, _, u in r.notes()], "pages": [row(p) for p in r.pages]}, ensure_ascii=False, indent=2)


def row(a: Answer) -> dict:
    return {"url": a.url, "status": a.status, "error": a.error, "seconds": round(a.seconds, 3), "size": a.size, "final": a.final}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sitecheck", description="Проверка сайта: битые ссылки, скорость, заголовки, сертификат.")
    p.add_argument("url", help="адрес сайта")
    p.add_argument("-o", "--output", type=Path, help="куда записать отчёт: .html или .json")
    p.add_argument("--pages", type=int, default=200, help="сколько страниц обойти (200)")
    p.add_argument("--delay", type=float, default=0.1, help="пауза между запросами к одному домену, секунды (0.1)")
    p.add_argument("--timeout", type=float, default=15, help="сколько ждать ответа, секунды (15)")
    p.add_argument("--no-external", action="store_true", help="не проверять ссылки на другие сайты")
    a = p.parse_args(argv)
    url = a.url if "://" in a.url else "https://" + a.url
    if not urlsplit(url).hostname or urlsplit(url).scheme not in ("http", "https"):
        p.error("нужен адрес сайта, например example.com")
    if a.pages < 1 or a.delay < 0 or a.timeout <= 0:
        p.error("числа должны быть больше нуля")
    tty = sys.stderr.isatty()
    try:
        r = crawl(url, a.pages, external=not a.no_external, client=Client(a.timeout, a.delay), progress=lambda done, left: tty and print(f"\rПроверено {done}, в очереди {left}   ", end="", file=sys.stderr))
    except KeyboardInterrupt:
        print("\nОстановлено", file=sys.stderr)
        return 130
    if tty:
        print("\r" + " " * 50 + "\r", end="", file=sys.stderr)
    if r.pages[0].broken:
        print(f"{url}: {r.pages[0].reason}", file=sys.stderr)
        return 2
    broken = r.broken()
    print(f"{r.start}\nСтраниц: {len(r.pages)}, файлов и внешних ссылок: {len(r.others)}, время {r.seconds:.0f} с")
    if r.certificate_days is not None:
        print(f"Сертификат: ещё {r.certificate_days} дн.")
    print(f"Не открываются: {len(broken)}")
    for x in broken:
        print(f"  {x.url}\n    {x.reason}" + (f", ссылка на {r.found_on[x.url][0]}" if r.found_on.get(x.url) else ""))
    for title, _, urls in r.notes():
        print(f"{title}: {len(urls)}")
    if a.output:
        a.output.write_text(to_json(r) if a.output.suffix.lower() == ".json" else to_html(r), encoding="utf-8")
        print(f"Отчёт: {a.output}")
    return 1 if broken else 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # старая консоль Windows знает не все знаки
    sys.exit(main())
