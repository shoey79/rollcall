"""Email alerts: red alerts as they happen (a burst grouped into one email), each "back up" if wanted,
and a daily digest of everything that needs attention.

Sent through any SMTP server (an internal relay with no sign-in, or with a user name and password,
over STARTTLS, SSL or plain), or through Microsoft 365 with Microsoft Graph (an app registration
with the Mail.Send application permission), so no mailbox password is needed.
"""
from __future__ import annotations

import asyncio
import base64
import html
import ipaddress
import logging
import os
import smtplib
import socket
import ssl
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import aiohttp
from urllib.parse import quote

log = logging.getLogger("rollcall.email")

CATEGORIES = ("devices", "services", "network", "agents", "backups", "security", "updates")
DOT = {"ok": "#16a34a", "red": "#dc2626", "amber": "#d97706", "event": "#d97706", "info": "#2563eb"}
GROUP_SECONDS = 60      # alerts arriving within this long of the first go in one email
MASK = "••••••••"       # a saved password, as the Settings dialog shows it
LOGIN = os.environ.get("PM_M365_LOGIN", "https://login.microsoftonline.com")   # overridable for testing
GRAPH = os.environ.get("PM_M365_GRAPH", "https://graph.microsoft.com")
SMTP_TOTAL = 30          # seconds for one SMTP send, all of it: well before a proxy in front of the page gives up
SMTP_CONNECT = 10        # seconds to wait for each of the server's addresses to answer
LOOKUP_WAIT = 12         # seconds to wait for its name to look up


CAT_LABELS = {"devices": "devices not responding", "services": "service checks", "network": "SNMP and syslog",
              "agents": "agent checks", "backups": "backups", "security": "security",
              "updates": "updates"}


def describe(opts: dict) -> str:
    """One sentence on what these settings email, for the test email."""
    now = [w for k, d, w in (("email_red", True, "red alerts"), ("email_warnings", False, "amber warnings and events")) if opts.get(k, d)]
    when = [" and ".join(now) + " as they happen"] if now else []
    if opts.get("email_recovery", True):
        when.append("an email when things come back")
    if opts.get("email_digest", True) and opts.get("email_digest_time"):
        when.append(f"a daily summary at {opts['email_digest_time']}")
    about = [CAT_LABELS[c] for c in CATEGORIES if opts.get(f"email_about_{c}", True)]
    if not when or not about:
        return "With these settings nothing else will be emailed."
    j = lambda xs: xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]  # noqa: E731
    return f"You'll get {j(when)}, about {'everything' if len(about) == len(CATEGORIES) else j(about)}."


class EmailError(Exception):
    pass


def configured(opts: dict) -> bool:
    return opts.get("email_send", "off") != "off" and bool(opts.get("email_to"))


def _check(opts: dict) -> None:
    mode = opts.get("email_send", "off")
    if mode == "off":
        raise EmailError("Email is turned off (Send email with)")
    if not opts.get("email_to"):
        raise EmailError("No recipients: add at least one address under Send email to")
    if not opts.get("email_from"):
        raise EmailError("No sender: fill in Send email from")
    if mode == "smtp" and not opts.get("smtp_host"):
        raise EmailError("No SMTP server: fill in SMTP server")
    if mode == "microsoft365" and not all(opts.get(k) for k in ("m365_tenant_id", "m365_client_id", "m365_client_secret")):
        raise EmailError("Microsoft 365 needs the tenant ID, application (client) ID and client secret")


class Emailer:
    def __init__(self, opts_getter, state: dict, save_state):
        self._opts = opts_getter          # the add-on's current options (they can change in Settings)
        # state: a dict, or a function giving one (the monitor's saved settings), where the last day's reds are kept
        self._state = state if callable(state) else (lambda: state)
        self._save = save_state
        self.queue: list[tuple[float, str, str, str]] = []
        self._flush_task: asyncio.Task | None = None
        self._token: tuple[str, float] | None = None
        self.recent: list[tuple[float, str, str]] = []   # alerts not emailed (amber, events): for the digest
        self.last_error = ""

    # -- what gets sent -------------------------------------------------------------------
    @property
    def state(self) -> dict:
        return self._state()

    def _remember(self, title: str, message: str, level: str, tag: str | None, now: float) -> None:
        """Every red, and when it cleared (the same tag's back-up), for the daily summary's last 24 hours (1.120).
        Kept whether or not red emails are on, and across restarts."""
        st = self.state
        reds = [r for r in (st.get("email_reds") or []) if r.get("t", 0) > now - 86400]
        if level == "red":
            reds.append({"t": round(now), "title": _plain(title)[:200], "msg": str(message)[:300], "tag": tag or ""})
        elif level == "ok" and tag:
            for r in reversed(reds):
                if r.get("tag") == tag and not r.get("cleared"):
                    r["cleared"] = round(now)
                    break
            else:
                return
        else:
            return
        st["email_reds"] = reds[-300:]
        try:
            self._save()
        except OSError as e:
            log.warning("Couldn't save the day's alerts: %s", e)

    def reds_24h(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        return [r for r in (self.state.get("email_reds") or []) if r.get("t", 0) > now - 86400]

    def alert(self, title: str, message: str, level: str, cat: str | None = None, tag: str | None = None) -> None:
        """Called for every notification. level: red, ok (its "back up"), amber, event or info.
        cat: what it's about (CATEGORIES), each of which can be ticked off in Settings.
        Red, back up (email_recovery) and info are emailed now; amber and events too with
        email_warnings, otherwise they wait for the daily summary."""
        opts = self._opts()
        if not configured(opts) or (cat and not opts.get(f"email_about_{cat}", True)):
            return
        now = time.time()
        self._remember(title, message, level, tag, now)
        if level == "red":
            send_now = opts.get("email_red", True)
        elif level == "ok":
            send_now = opts.get("email_recovery", True)
        elif level in ("amber", "event"):
            send_now = opts.get("email_warnings", False)
            if not send_now:
                self.recent = [r for r in self.recent if r[0] > now - 86400][-200:] + [(now, title, message)]
        else:
            send_now = level == "info"
        if send_now:
            self.queue.append((now, title, message, level))
            if not self._flush_task or self._flush_task.done():
                self._flush_task = asyncio.get_event_loop().create_task(self._flush_later())

    async def _flush_later(self) -> None:
        await asyncio.sleep(GROUP_SECONDS)
        items, self.queue = self.queue, []
        if not items:
            return
        problems = [i for i in items if i[3] != "ok"]
        names = [_plain(i[1]) for i in items]
        if len(items) == 1:
            subject = f"Rollcall: {names[0]}"
        else:
            subject = (f"Rollcall: {len(problems)} alert{'s' if len(problems) != 1 else ''}" if problems else "Rollcall: back to normal") \
                + (f" ({names[0]}, …)" if len(items) > 1 else "")
        rows = [(time.strftime("%H:%M", time.localtime(t)), level, _plain(ti), msg) for t, ti, msg, level in items]
        text = "\n".join(f"{w}  {'BACK UP ' if lv == 'ok' else ''}{ti}\n      {m}" for w, lv, ti, m in rows)
        n_red = sum(1 for i in items if i[3] == "red")
        lead = (f"{n_red} new problem{'s' if n_red != 1 else ''}" if n_red else
                "Back to normal" if all(i[3] == "ok" for i in items) else f"{len(items)} update{'s' if len(items) != 1 else ''}")
        body = _lead(lead, "red" if n_red else "ok" if all(i[3] == "ok" for i in items) else "amber",
                     time.strftime("%d %b %Y, %H:%M", time.localtime(items[-1][0]))) + _rows([(lv, ti, m, w) for w, lv, ti, m in rows])
        try:
            await self.send(subject, text + self._footer_text(), _page("Rollcall alerts", body, self._link()))
        except EmailError as e:
            log.warning("Couldn't send the alert email: %s", e)

    async def digest(self, sections: list[tuple[str, list[tuple[str, str, str]]]], summary: str) -> None:
        """The daily email. sections: [(heading, [(dot colour, name and check, detail)])], what needs attention now;
        then every red of the last 24 hours, cleared or not (1.120), and other alerts not emailed at the time."""
        now = time.time()
        when = lambda t: time.strftime("%H:%M", time.localtime(t)) if now - t < 20 * 3600 else time.strftime("%a %H:%M", time.localtime(t))  # noqa: E731
        reds = []
        for r in self.reds_24h(now):
            if r.get("cleared"):
                mins = max(1, round((r["cleared"] - r["t"]) / 60))
                took = f"{mins} min" if mins < 90 else f"{mins / 60:.1f} h"
                reds.append(("cleared", r["title"], f"{r.get('msg') or ''}", f"{when(r['t'])}, cleared after {took}"))
            else:
                reds.append(("red", r["title"], f"{r.get('msg') or ''}", f"{when(r['t'])}, not cleared"))
        rec = [r for r in self.recent if r[0] > now - 86400]
        n = sum(len(s[1]) for s in sections if s[0] != "Paused")
        n_red = sum(len(s[1]) for s in sections if s[0] in ("Not responding", "Red"))
        subject = f"Rollcall daily summary: {'all clear' if not n else str(n) + (' things need' if n != 1 else ' thing needs') + ' attention'}" \
            + (f" · {len(reds)} red in the last 24 h" if reds else "")
        text = summary + "\n\n" + "\n\n".join(h + "\n" + "\n".join(f"- {w}: {d}" for _c, w, d in rows) for h, rows in sections)
        if reds:
            text += "\n\nRed in the last 24 hours\n" + "\n".join(f"- {t} ({w}): {m}" for _c, t, m, w in reds)
        if rec:
            text += "\n\nOther alerts (not emailed at the time)\n" + "\n".join(f"- {_plain(t)}: {m}" for _w, t, m in rec)
        stats = [(str(n_red), "red now", "red" if n_red else "ok"), (str(n - n_red), "amber now", "amber" if n - n_red else "ok"),
                 (str(len(reds)), "red in 24 h", "red" if any(r[0] == "red" for r in reds) else "amber" if reds else "ok")]
        body = _lead("All clear" if not n else "Needs attention", "red" if n_red else "amber" if n else "ok", summary) + _stats(stats)
        for h, rows in sections:
            body += _heading(h) + _rows([(c, w, d, "") for c, w, d in rows])
        body += _heading("Red in the last 24 hours") + (_rows([(c, t, m, w) for c, t, m, w in reds]) if reds else
                                                        '<p style="margin:0;font-size:14px;color:#4b5563">Nothing went red.</p>')
        if rec:
            body += _heading("Other alerts, not emailed at the time") + _rows([("amber", _plain(t), m, when(w)) for w, t, m in rec])
        await self.send(subject, text + self._footer_text(), _page("Rollcall daily summary", body, self._link()))
        self.recent = []

    def _link(self) -> str:
        return str(self._opts().get("notification_url") or "")

    def _footer_text(self) -> str:
        link = self._link()
        return f"\n\n{'Open Rollcall: ' + link if link else ''}\nSent by Rollcall. Change what's emailed under Manage > Settings > Email."

    # -- sending --------------------------------------------------------------------------
    async def send(self, subject: str, text: str, html_body: str, opts: dict | None = None, attach: list | None = None) -> None:
        """attach: [(file name, bytes, "type/subtype")], e.g. the monthly report's PDF (1.147)."""
        opts = opts or self._opts()
        _check(opts)
        try:
            if opts["email_send"] == "microsoft365":
                await self._graph(opts, subject, html_body, attach)
            else:
                try:
                    await asyncio.wait_for(asyncio.to_thread(self._smtp, opts, subject, text, html_body, attach), SMTP_TOTAL + 5)
                except asyncio.TimeoutError:
                    raise EmailError(f"no answer from {opts['smtp_host']} within {SMTP_TOTAL} seconds") from None
        except EmailError as e:
            self.last_error = str(e)
            log.warning("Email to %s not sent: %s", ", ".join(opts.get("email_to") or []), e)
            raise
        self.last_error = ""
        log.info("Emailed %s: %s", ", ".join(opts["email_to"]), subject)

    @staticmethod
    def _smtp(opts: dict, subject: str, text: str, html_body: str, attach: list | None = None) -> None:
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, opts["email_from"], ", ".join(opts["email_to"])
        msg["Date"], msg["Message-ID"] = formatdate(localtime=True), make_msgid(domain=opts["email_from"].split("@")[-1] or None)
        msg.set_content(text)
        msg.add_alternative(html_body, subtype="html")
        for name, data, ctype in attach or []:
            main, sub = ctype.split("/", 1)
            msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
        host, port, sec = opts["smtp_host"], int(opts.get("smtp_port") or 25), opts.get("smtp_security", "starttls")
        ctx = ssl.create_default_context()
        if not opts.get("smtp_check_certificate", True):
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # an internal server's own certificate
        start = time.monotonic()
        addrs, steps = _smtp_addresses(host, port)  # looked up here, so a slow lookup is timed and reported
        try:
            s = _smtp_connect(host, port, addrs, steps, ctx if sec == "ssl" else None, start)
            with s:
                s.ehlo()
                if sec == "starttls":
                    if not s.has_extn("starttls"):
                        raise EmailError(f"{host} doesn't offer STARTTLS on port {port}; choose SSL or none")
                    s.starttls(context=ctx)
                    s.ehlo()
                if opts.get("smtp_username"):
                    s.login(opts["smtp_username"], opts.get("smtp_password") or "")
                refused = s.send_message(msg)
                if refused:
                    raise EmailError("refused for " + ", ".join(refused))
        except smtplib.SMTPAuthenticationError as e:
            raise EmailError(f"the server didn't accept the user name or password ({e.smtp_code})") from None
        except smtplib.SMTPRecipientsRefused as e:
            raise EmailError("the server refused the recipients: " + ", ".join(e.recipients)) from None
        except smtplib.SMTPSenderRefused as e:
            raise EmailError(f"the server refused the sender address ({e.smtp_code} {e.smtp_error.decode(errors='replace')[:120]})") from None
        except smtplib.SMTPResponseException as e:
            raise EmailError(f"the server said {e.smtp_code} {e.smtp_error.decode(errors='replace')[:160]}") from None
        except ssl.SSLError as e:
            hint = ("; if it's an internal server with its own certificate, turn off Check the server's certificate"
                    if "CERTIFICATE_VERIFY_FAILED" in str(e) else "; check the port and security setting")
            raise EmailError(f"TLS failed ({e.reason or e}){hint}") from None
        except (OSError, smtplib.SMTPException) as e:
            raise EmailError(f"{host}:{port} stopped answering ({e})") from None

    async def _graph(self, opts: dict, subject: str, html_body: str, attach: list | None = None) -> None:
        timeout = aiohttp.ClientTimeout(total=30)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            if not self._token or self._token[1] < time.time() + 60:
                try:
                    async with s.post(f"{LOGIN}/{opts['m365_tenant_id']}/oauth2/v2.0/token", data={
                            "client_id": opts["m365_client_id"], "client_secret": opts["m365_client_secret"],
                            "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}) as r:
                        j = await r.json(content_type=None)
                except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
                    raise EmailError(f"couldn't reach Microsoft's sign-in ({e})") from None
                if r.status != 200 or "access_token" not in j:
                    raise EmailError("Microsoft 365 sign-in failed: " + str(j.get("error_description") or j.get("error") or r.status).split("\r\n")[0][:200])
                self._token = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
            body = {"message": {"subject": subject, "body": {"contentType": "HTML", "content": html_body},
                                "toRecipients": [{"emailAddress": {"address": a}} for a in opts["email_to"]]},
                    "saveToSentItems": False}
            if attach:
                body["message"]["attachments"] = [{"@odata.type": "#microsoft.graph.fileAttachment", "name": n, "contentType": t,
                                                   "contentBytes": base64.b64encode(d).decode()} for n, d, t in attach]
            try:
                async with s.post(f"{GRAPH}/v1.0/users/{quote(opts['email_from'])}/sendMail", json=body,
                                  headers={"Authorization": f"Bearer {self._token[0]}"}) as r:
                    if r.status != 202:
                        j = await r.json(content_type=None)
                        err = (j.get("error") or {}) if isinstance(j, dict) else {}
                        if r.status in (401, 403):
                            self._token = None
                        hint = " (has the app got the Mail.Send application permission, with admin consent?)" if r.status == 403 else ""
                        raise EmailError(f"Microsoft 365 didn't send it: {err.get('code') or r.status} {str(err.get('message') or '')[:160]}{hint}")
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                raise EmailError(f"couldn't reach Microsoft Graph ({e})") from None


# The emails' look (1.120): a strip of colour for the overall state, then one block per alert with a label (DOWN,
# BACK UP...), the device and check, what happened and when. Tables and inline styles, as mail programs need.
PILL = {"red": ("#b91c1c", "#fee2e2", "PROBLEM"), "ok": ("#15803d", "#dcfce7", "BACK UP"), "amber": ("#a16207", "#fef3c7", "WARNING"),
        "event": ("#a16207", "#fef3c7", "EVENT"), "info": ("#1d4ed8", "#dbeafe", "INFO"), "grey": ("#4b5563", "#f3f4f6", "PAUSED"),
        "green": ("#15803d", "#dcfce7", "OK"), "cleared": ("#15803d", "#dcfce7", "CLEARED")}
BAR = {"red": "#dc2626", "amber": "#d97706", "ok": "#16a34a"}


def _lead(text: str, tone: str, sub: str) -> str:
    return (f'<table role="presentation" style="border-collapse:collapse;width:100%;margin:0 0 14px"><tr>'
            f'<td style="width:6px;background:{BAR.get(tone, "#6b7280")};border-radius:3px"></td>'
            f'<td style="padding:2px 0 2px 12px"><div style="font-size:20px;font-weight:700;color:#111827">{html.escape(text)}</div>'
            f'<div style="font-size:13px;color:#4b5563;margin-top:2px">{html.escape(sub)}</div></td></tr></table>')


def _stats(stats: list[tuple[str, str, str]]) -> str:
    cells = "".join(f'<td style="padding:10px 12px;border:1px solid #e5e7eb;border-radius:8px;width:33%;text-align:center">'
                    f'<div style="font-size:22px;font-weight:700;color:{BAR.get(t, "#111827") if v != "0" else "#111827"}">{html.escape(v)}</div>'
                    f'<div style="font-size:12px;color:#4b5563">{html.escape(label)}</div></td>' for v, label, t in stats)
    return f'<table role="presentation" style="border-collapse:separate;border-spacing:6px 0;width:100%;margin:0 0 6px"><tr>{cells}</tr></table>'


def _heading(h: str) -> str:
    return f'<h3 style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#4b5563;margin:20px 0 6px">{html.escape(h)}</h3>'


def _rows(rows: list[tuple[str, str, str, str]]) -> str:
    """rows: (kind, 'Device: check', what happened, when)."""
    out = ""
    for kind, title, msg, when in rows:
        fg, bg, label = PILL.get(kind, PILL["red"])
        dev, _, check = title.partition(": ") if ": " in title else title.partition(" · ")
        chk = f'<span style="font-weight:400;color:#4b5563"> · {html.escape(check)}</span>' if check else ""
        what = f'<div style="font-size:13.5px;color:#374151;margin-top:2px">{html.escape(msg)}</div>' if msg else ""
        out += (f'<tr><td style="padding:10px 0;border-top:1px solid #e5e7eb;vertical-align:top;width:86px">'
                f'<span style="display:inline-block;padding:2px 7px;border-radius:4px;background:{bg};color:{fg};font-size:11px;font-weight:700;letter-spacing:.04em">{label}</span></td>'
                f'<td style="padding:10px 8px;border-top:1px solid #e5e7eb;vertical-align:top">'
                f'<div style="font-size:15px;font-weight:700;color:#111827">{html.escape(dev)}{chk}</div>{what}</td>'
                f'<td style="padding:10px 0;border-top:1px solid #e5e7eb;vertical-align:top;text-align:right;white-space:nowrap;font-size:12.5px;color:#6b7280;width:1%">{html.escape(when)}</td></tr>')
    return f'<table role="presentation" style="border-collapse:collapse;width:100%">{out}</table>'


def _plain(title: str) -> str:
    """A notification title without its emoji, for subjects."""
    t = title.strip()
    return t.split(" ", 1)[1] if t and not t[0].isascii() and " " in t else t


def _page(heading: str, body: str, link: str) -> str:
    btn = (f'<p style="margin:20px 0 0"><a href="{html.escape(link)}" style="display:inline-block;background:#2563eb;color:#fff;text-decoration:none;'
           f'padding:10px 16px;border-radius:6px;font-size:14px;font-weight:600">Open Rollcall</a></p>') if link else ""
    return (f'<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"></head>'
            f'<body style="margin:0;padding:20px 12px;background:#f3f4f6;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#111827">'
            f'<div style="max-width:640px;margin:0 auto">'
            f'<div style="font-size:12px;font-weight:700;letter-spacing:.12em;color:#6b7280;margin:0 0 8px 4px">ROLLCALL · {html.escape(heading.replace("Rollcall ", "").upper())}</div>'
            f'<div style="background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:20px 22px">{body}{btn}</div>'
            '<p style="margin:12px 4px 0;font-size:12px;color:#6b7280">Sent by Rollcall. Change what&#39;s emailed under Manage &gt; Settings &gt; Email.</p>'
            f'</div></body></html>')


def lookup(name: str, wait: float | None = None) -> dict:
    """Look a name up the way everything in Rollcall does (the container's own resolver), timed:
    {"addresses": [...], "seconds": n, "error": "..."}. Gives up waiting after `wait` seconds."""
    wait = LOOKUP_WAIT if wait is None else wait
    start, out = time.monotonic(), {"addresses": [], "error": ""}
    try:
        out["addresses"] = [str(ipaddress.ip_address(name))]
        out["seconds"] = 0.0
        return out
    except ValueError:
        pass
    box: dict = {}

    def run():
        try:
            box["infos"] = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        except OSError as e:
            box["error"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(wait)
    out["seconds"] = round(time.monotonic() - start, 1)
    if t.is_alive():
        out["error"] = f"no answer after {wait:g} seconds"
    elif "error" in box:
        e = box["error"]
        out["error"] = getattr(e, "strerror", None) or str(e)
    else:
        seen = []
        for fam, *_rest, sa in box.get("infos") or []:
            if sa[0] not in seen:
                seen.append(sa[0])
        out["addresses"] = seen
    return out


def resolver_settings(path: str = "/etc/resolv.conf") -> list[str]:
    """The nameserver, search and options lines the container looks names up with."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.strip() for ln in f if ln.strip().startswith(("nameserver", "search", "domain", "options"))][:20]
    except OSError:
        return []


class _PinTo:
    """Connects to one chosen address while smtplib keeps the server's name (connect() stores it for the
    certificate check and SNI, with SSL straight away or after STARTTLS)."""
    pin = ""

    def _get_socket(self, host, port, timeout):
        return super()._get_socket(self.pin or host, port, timeout)


class _Pinned(_PinTo, smtplib.SMTP):
    pass


class _PinnedSSL(_PinTo, smtplib.SMTP_SSL):
    pass


def _smtp_addresses(host: str, port: int) -> tuple[list[str], list[str]]:
    r = lookup(host)
    if r["error"] or not r["addresses"]:
        raise EmailError(f"couldn't look up {host} ({r['error'] or 'no addresses'}, {r['seconds']:g} s)")
    if r["addresses"] == [host]:
        return r["addresses"], []
    return r["addresses"], [f"looked up {host}: {', '.join(r['addresses'])} ({r['seconds']:g} s)"]


def _smtp_connect(host: str, port: int, addrs: list[str], steps: list[str], ssl_ctx, start: float):
    """Try each of the server's addresses in turn (an address at another site that doesn't answer shouldn't
    hold up the one that does), keeping the server's name for TLS. Says what happened to each if none answers."""
    for ip in addrs:
        left = SMTP_TOTAL - (time.monotonic() - start)
        if left <= 1:
            steps.append(f"{ip}:{port} not tried (out of time)")
            continue
        wait = min(SMTP_CONNECT, left)
        t0 = time.monotonic()
        # local_hostname avoids a reverse lookup of our own name, which can be as slow as the forward one.
        s = (_PinnedSSL(timeout=wait, context=ssl_ctx, local_hostname=socket.gethostname()) if ssl_ctx
             else _Pinned(timeout=wait, local_hostname=socket.gethostname()))
        s.pin, s._host = ip, host   # the name for TLS: Python 3.13's connect() sets it too, 3.12's doesn't
        try:
            s.connect(host, port)
            s.timeout = max(5, SMTP_TOTAL - (time.monotonic() - start))
            if s.sock:
                s.sock.settimeout(s.timeout)
            return s
        except ssl.SSLError:
            s.close()
            raise
        except (OSError, smtplib.SMTPException) as e:
            s.close()
            took = time.monotonic() - t0
            timed_out = isinstance(e, (socket.timeout, TimeoutError)) or "timed out" in str(e)  # or in the greeting
            why = f"no answer after {took:.0f} s" if timed_out else (
                getattr(e, "strerror", None) or str(e) or type(e).__name__)
            steps.append(f"{ip}:{port} {why}")
    raise EmailError(f"couldn't reach {host}:{port}: " + "; ".join(steps))
