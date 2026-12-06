#!/usr/bin/env python3
"""
DarkMode - personal digital-footprint removal toolkit (self-use only).

Acts only on the identifiers in YOUR profile.json. It does not solve CAPTCHAs or
forge submissions; it guides each opt-out, generates/sends legal deletion
requests (POPIA / CCPA / GDPR), audits where your usernames exist, tracks
status, and builds search queries so you can verify removals.

Usage (global flags go BEFORE --run):
  python darkmode.py                       # interactive numbered menu
  python darkmode.py --run 9               # run one option non-interactively
  python darkmode.py -v --timeout 15 --run 4
  python darkmode.py --no-color -o out_dir

Email sending env vars: SMTP_HOST, SMTP_PORT (587), SMTP_USER, SMTP_PASS
Requirements: Python 3.9+, standard library only.
"""
import argparse
import json
import logging
import os
import secrets
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from collections import Counter
from datetime import date, datetime
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote_plus, urljoin

ROOT = Path(__file__).resolve().parent
REGISTRY, PROFILE, STATE = ROOT / "registry.json", ROOT / "profile.json", ROOT / "state.json"
KINDS = ("brokers", "accounts", "search")
STATUSES = ("pending", "found", "submitted", "confirmed", "removed")
LIST_FIELDS = ("aliases", "usernames", "emails", "phones", "addresses")
UA = {"User-Agent": "Mozilla/5.0 (DarkMode footprint audit)"}
DELAY = 0.4  # seconds between audit requests
ENGINES = {"google": "https://www.google.com/search?q={}",
           "bing": "https://www.bing.com/search?q={}",
           "duckduckgo": "https://duckduckgo.com/?q={}"}
TEMPLATE = {"full_name": "", "aliases": [], "usernames": [], "emails": [], "phones": [],
            "addresses": [], "country": "ZA", "law": "popia", "contact_email": ""}
LAWS = {
    "popia": ("POPIA section 24 (Act 4 of 2013, South Africa)",
              "delete or destroy my personal information and any record of it that you "
              "are no longer authorised to retain"),
    "ccpa": ("CCPA/CPRA Cal. Civ. Code 1798.105",
             "delete all personal information you have collected about me and direct "
             "any service providers and contractors to do the same"),
    "gdpr": ("GDPR Article 17 (right to erasure)",
             "erase all personal data you hold about me without undue delay"),
}

MASK = r"""
            ___________
        .-'             '-.
       /    ___     ___    \
      |   .'___`. .'___`.   |
      |   \ (o) / \ (o) /   |
      |    `---'   `---'    |
      |         / \         |
      |     .--'   '--.     |
      |    (_.-'^^^'-._)    |
       \       '---'       /
        '.      ___      .'
          '-.__\_/__.-'
""".strip("\n")

TITLE = r"""
 ____             _    __  __           _
|  _ \  __ _ _ __| | _|  \/  | ___   __| | ___
| | | |/ _` | '__| |/ / |\/| |/ _ \ / _` |/ _ \
| |_| | (_| | |  |   <| |  | | (_) | (_| |  __/
|____/ \__,_|_|  |_|\_\_|  |_|\___/ \__,_|\___|
""".strip("\n")

log = logging.getLogger("darkmode")
ARGS = argparse.Namespace(output="darkmode_out", timeout=10, color=True)


# ---------------------------------------------------------------- helpers
def c(code, text, bold=False):
    """Neon-gray styling via ANSI 256-color (240 dim ... 255 bright)."""
    if not ARGS.color:
        return text
    return f"\033[{'1;' if bold else ''}38;5;{code}m{text}\033[0m"


def ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def load(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def save(path, data):
    path.write_text(json.dumps(data, indent=2))


def outdir():
    d = Path(ARGS.output)
    d.mkdir(parents=True, exist_ok=True)
    return d


def items(kind):
    return [i for i in load(REGISTRY, {}).get(kind, []) if i.get("enabled", True)]


def status_of(state, iid):
    return state.get(iid, {}).get("status", "pending")


def set_status(state, iid, status, note=""):
    state[iid] = {"status": status, "date": date.today().isoformat(), "note": note}
    save(STATE, state)


def need_profile():
    if not PROFILE.exists() or not load(PROFILE, {}).get("full_name"):
        print(c(245, "No profile yet - set one up first (option 1)."))
        return None
    p = {**TEMPLATE, **load(PROFILE, {})}
    if p["law"] not in LAWS:
        p["law"] = "popia"
    return p


def identifiers(p):
    rows = [("Name", [p["full_name"]] + p["aliases"]), ("Username", p["usernames"]),
            ("Email", p["emails"]), ("Phone", p["phones"]), ("Address", p["addresses"])]
    return "\n".join(f"  - {k}: {v}" for k, vals in rows for v in vals if v)


def build_letter(p, item):
    if item.get("body"):
        return item["body"].format(name=item["name"], ids=identifiers(p), sender=p["full_name"])
    label, action = LAWS[p["law"]]
    return (f"To the Privacy/Data Protection Officer, {item['name']},\n\n"
            f"Under {label}, I request that you {action}.\n\n"
            f"Identifiers you may hold for me:\n{identifiers(p)}\n\n"
            "Please also stop selling or sharing this information, suppress it from any "
            "future data you acquire, and confirm in writing once complete. If you need "
            "to verify my identity, reply with what you require.\n\n"
            f"Regards,\n{p['full_name']}\n")


def smtp_connect():
    host, user, pw = os.getenv("SMTP_HOST"), os.getenv("SMTP_USER"), os.getenv("SMTP_PASS")
    if not (host and user and pw):
        print(c(245, "Set SMTP_HOST, SMTP_USER, SMTP_PASS to send."))
        return None
    s = smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=ARGS.timeout)
    s.starttls(context=ssl.create_default_context())
    s.login(user, pw)
    return s


def probe(url):
    """True = exists, False = 404, None = unknown (blocked/error)."""
    try:
        return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=ARGS.timeout).status == 200
    except urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception as e:
        log.debug("probe %s failed: %s", url, e)
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # surface 3xx as HTTPError so we judge the target ourselves


_OPENER = urllib.request.build_opener(_NoRedirect)
REDIRECTS = (301, 302, 303, 307, 308)
REASONS = {"found": "soft-404 (site 'finds' random handles)",
           "unverified": "returns 200 for non-existent handles",
           "unknown": "blocked or erroring"}


def fetch(url, keep="", hop=0):
    """-> (status, body). Redirects are NOT blindly followed: one hop is followed only
    if the target still contains the handle (canonical case/slash redirect); anything
    else (login page, homepage) is returned as the 3xx. status None = network error."""
    for attempt in range(3):
        try:
            r = _OPENER.open(urllib.request.Request(url, headers=UA), timeout=ARGS.timeout)
            return r.status, r.read(300_000).decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            if e.code in REDIRECTS:
                loc = urljoin(url, e.headers.get("Location", ""))
                if hop == 0 and keep and keep.lower() in loc.lower():
                    return fetch(loc, keep, 1)
                return e.code, ""
            if e.code in (429, 500, 502, 503):
                time.sleep(2 * (attempt + 1))
                continue
            return e.code, ""
        except Exception as ex:
            log.debug("fetch %s: %s", url, ex)
            time.sleep(1)
    return None, ""


def classify(site, u):
    """found (200 + handle present) | unverified (200, handle not in HTML)
    | absent | unknown (blocked/error)."""
    st, body = fetch(site["check"].format(u=quote_plus(u)), keep=u)
    log.debug("%s %s -> %s", site["id"], u, st)
    if st is None or st in (401, 403, 429) or st >= 500:
        return "unknown"
    if st != 200:
        return "absent"
    low = body.lower()
    if any(m.lower() in low for m in site.get("absent", [])):
        return "absent"
    return "found" if u.lower() in low else "unverified"


def audit(sites, usernames):
    """Control-calibrated detection. Per site, a random non-existent handle must come
    back 'absent' or the site is skipped as untrustworthy. Returns
    (confirmed, likely, skipped) lists of (site, detail)."""
    confirmed, likely, skipped = [], [], []
    for site in sites:
        ctl = classify(site, "dm" + secrets.token_hex(7))
        time.sleep(DELAY)
        if ctl != "absent":
            skipped.append((site, REASONS[ctl]))
            continue
        for u in usernames:
            r = classify(site, u)
            time.sleep(DELAY)
            if r == "found":
                confirmed.append((site, u))
            elif r in ("unverified", "unknown"):
                likely.append((site, f"{u} ({'200 but handle not in static HTML' if r == 'unverified' else 'blocked mid-run'})"))
    return confirmed, likely, skipped


def walk(kind, statuses=("pending",)):
    """Guided web opt-out loop shared by brokers / accounts / search."""
    p = need_profile()
    if not p:
        return
    state = load(STATE, {})
    todo = [i for i in items(kind) if i["method"] == "web" and status_of(state, i["id"]) in statuses]
    todo.sort(key=lambda i: status_of(state, i["id"]) != "found")
    if not todo:
        return print(c(245, "Nothing pending here."))
    print("\nYour details (paste into forms):\n" + identifiers(p) + "\n")
    open_all = ask("Open each page in your browser? [y/N] ").lower() == "y"
    for i in todo:
        found = status_of(state, i["id"]) == "found"
        print(f"\n{c(255, i['name'], True)}{c(250, '  (account found: ' + state[i['id']]['note'] + ')') if found else ''}")
        print(f"  {i['url']}")
        if i.get("notes"):
            print(c(245, f"  note: {i['notes']}"))
        if open_all:
            webbrowser.open(i["url"])
        ans = ask("  [d]one / [s]kip / [q]uit > ").lower()
        if ans == "q":
            break
        if ans == "d":
            set_status(state, i["id"], "submitted")


# ---------------------------------------------------------------- options
def opt_profile():
    p = {**TEMPLATE, **load(PROFILE, {})}
    print(c(245, "Enter to keep current value. Separate multiple values with ';'."))
    for k in TEMPLATE:
        cur = "; ".join(p[k]) if k in LIST_FIELDS else p[k]
        v = ask(f"  {k} [{cur}]: ")
        if v:
            p[k] = [x.strip() for x in v.split(";") if x.strip()] if k in LIST_FIELDS else v
    if p["law"] not in LAWS:
        print(c(245, f"  law must be one of {', '.join(LAWS)}; using popia"))
        p["law"] = "popia"
    save(PROFILE, p)
    PROFILE.chmod(0o600)
    print(c(250, "Saved profile.json (gitignored - never commit it)."))


def opt_brokers():
    walk("brokers")


def opt_letters():
    p = need_profile()
    if not p:
        return
    state = load(STATE, {})
    todo = [i for k in KINDS for i in items(k) if i["method"] == "email" and status_of(state, i["id"]) == "pending"]
    if not todo:
        return print(c(245, "No pending email targets in registry.json."))
    out = outdir()
    for i in todo:
        (out / f"{i['id']}.txt").write_text(build_letter(p, i))
    print(f"{len(todo)} letter(s) written to {out}/ - review/edit them first.")
    if ask("Send now via SMTP? [y/N] ").lower() != "y":
        return
    smtp = smtp_connect()
    if not smtp:
        return
    try:
        for i in todo:
            body = (out / f"{i['id']}.txt").read_text()
            if "[EDIT" in body:
                print(c(245, f"skip {i['name']}: fill in the [EDIT...] placeholder first"))
                continue
            m = EmailMessage()
            m["From"], m["To"] = os.getenv("SMTP_USER"), i["email"]
            m["Subject"] = f"Personal information removal request - {p['full_name']}"
            if p["contact_email"]:
                m["Reply-To"] = p["contact_email"]
            m.set_content(body)
            smtp.send_message(m)
            set_status(state, i["id"], "submitted")
            print(f"sent -> {i['name']}")
            time.sleep(2)
    finally:
        smtp.quit()


def opt_audit():
    p = need_profile()
    if not p:
        return
    if not p["usernames"]:
        return print(c(245, "Add usernames/handles to your profile first (option 1)."))
    sites = [i for i in items("accounts") if i.get("check")]
    print(f"Auditing {len(p['usernames'])} handle(s) on {len(sites)} sites (control-calibrated)...")
    confirmed, likely, skipped = audit(sites, p["usernames"])
    state = load(STATE, {})
    by_site = {}
    for site, u in confirmed:
        by_site.setdefault(site["id"], (site, []))[1].append(u)
    lines = ["# Footprint audit", "", "## Confirmed (200 + handle on page + control passed)"]
    for site, us in by_site.values():
        set_status(state, site["id"], "found", ", ".join(us))
        lines.append(f"- {site['name']}: {', '.join(us)}  ->  {site['url']}")
        print(c(255, f"  CONFIRMED  {site['name']}: {', '.join(us)}"))
    lines += ["", "## Likely - verify manually"] + [f"- {s['name']}: {d}" for s, d in likely]
    lines += ["", "## Skipped - automatic detection untrustworthy, check by hand"]
    lines += [f"- {s['name']}: {why}  ({s['check'].format(u='<handle>')})" for s, why in skipped]
    path = outdir() / "footprint.md"
    path.write_text("\n".join(lines) + "\n")
    print(f"\n{len(by_site)} confirmed, {len(likely)} likely, {len(skipped)} skipped. Report: {path}")
    print(c(245, "Only 'confirmed' hits are queued for deletion in option 5. Sites without a check "
                 "(X, Instagram, ...) are always covered in option 5."))


def opt_accounts():
    walk("accounts", statuses=("found", "pending"))


def opt_search():
    walk("search")


def opt_takedown():
    p = need_profile()
    if not p:
        return
    url, what = ask("URL of page/post: "), ask("What to remove (e.g. my name and photo): ")
    if not (url and what):
        return
    label, _ = LAWS[p["law"]]
    body = (f"Hello,\n\nI am the individual identified on {url}. Under {label} I request "
            f"removal of {what} from that page and any copies you control. Identifiers:\n"
            f"{identifiers(p)}\n\nPlease confirm in writing once removed.\n\nRegards,\n{p['full_name']}\n")
    path = outdir() / f"takedown_{datetime.now():%Y%m%d_%H%M%S}.txt"
    path.write_text(body)
    print(f"\n{body}\nSaved: {path}\nSend to the site owner (WHOIS / contact page / hosting abuse contact).")


def opt_verify():
    p = need_profile()
    if not p:
        return
    terms = [t for t in [p["full_name"]] + p["aliases"] + p["usernames"] + p["emails"] + p["phones"] if t]
    urls = [e.format(quote_plus(f'"{t}"')) for t in terms for e in ENGINES.values()]
    path = outdir() / "verify.txt"
    path.write_text("\n".join(urls) + "\n")
    print(f"{len(urls)} exact-match searches written to {path}")
    if ask(f"Open all {len(urls)} in browser? [y/N] ").lower() == "y":
        for u in urls:
            webbrowser.open(u)
            time.sleep(0.5)


def opt_dashboard():
    state = load(STATE, {})
    for k in KINDS:
        counts = Counter(status_of(state, i["id"]) for i in items(k))
        print(f"{c(255, k.upper().ljust(10), True)} " + "  ".join(f"{s}:{counts[s]}" for s in STATUSES if counts[s]))
    found = [f"{i['name']} ({state[i['id']]['note']})" for i in items("accounts") if status_of(state, i["id"]) == "found"]
    if found:
        print("\nAccounts still to delete: " + ", ".join(found))


def opt_due():
    days = int(ask("Re-check anything older than N days [90]: ") or 90)
    state, n = load(STATE, {}), 0
    for k in KINDS:
        for i in items(k):
            s = state.get(i["id"])
            age = (date.today() - datetime.fromisoformat(s["date"]).date()).days if s else None
            if age is None or age >= days:
                n += 1
                print(f"  {i['id']:<26}{status_of(state, i['id']):<11}{'never' if age is None else f'{age}d ago'}")
    print(f"{n} due. Re-search each; listings reappear (run option 8 to verify).")


def opt_links():
    for k in KINDS:
        for i in items(k):
            if not i.get("url"):
                continue
            r = probe(i["url"])
            flag = "ok" if r else ("CHECK" if r is False else "blocked?")
            print(f"  {flag:<9}{i['id']}")


MENU = {
    "1": ("Set up / edit profile", opt_profile),
    "2": ("Data brokers: guided opt-outs", opt_brokers),
    "3": ("Deletion letters (POPIA/CCPA/GDPR): write + send", opt_letters),
    "4": ("Footprint audit: where do my usernames exist?", opt_audit),
    "5": ("Account deletion walkthrough", opt_accounts),
    "6": ("Search engines & web archives removal", opt_search),
    "7": ("Custom takedown letter for a specific URL", opt_takedown),
    "8": ("Verify: exact-match searches on my identifiers", opt_verify),
    "9": ("Dashboard", opt_dashboard),
    "10": ("Due re-checks", opt_due),
    "11": ("Link health check", opt_links),
}


def banner():
    shades = [240, 243, 246, 249, 252, 255, 255, 252, 249, 246, 243, 240]
    for line, s in zip(MASK.splitlines(), shades):
        print(c(s, line, bold=s >= 252))
    print()
    for line in TITLE.splitlines():
        print(c(255, line, bold=True))
    print(c(244, "  personal footprint removal  |  self-use only  |  by DezTheJackal\n"))


def run(choice):
    entry = MENU.get(choice)
    if not entry:
        return print(c(245, "Pick a number from the menu."))
    try:
        entry[1]()
    except (urllib.error.URLError, smtplib.SMTPException, OSError) as e:
        log.error("%s", e)


def menu():
    banner()
    while True:
        print()
        for k, (label, _) in MENU.items():
            print(f"  {c(255, f'[{k}]'.ljust(6), True)}{c(250, label)}")
        print(f"  {c(255, '[0]'.ljust(6), True)}{c(250, 'Exit')}")
        ch = ask(c(255, "\ndarkmode> ", True))
        if ch in ("0", "q", "exit"):
            return
        if ch:
            run(ch)


def main():
    ap = argparse.ArgumentParser(description="DarkMode - personal footprint removal toolkit")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-o", "--output", default="darkmode_out", help="output dir for letters/reports")
    ap.add_argument("--timeout", type=int, default=10, help="network timeout (s)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--run", metavar="N", help="run menu option N and exit")
    a = ap.parse_args()
    ARGS.output, ARGS.timeout = a.output, a.timeout
    ARGS.color = not (a.no_color or os.getenv("NO_COLOR") or not sys.stdout.isatty())
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(message)s")
    try:
        run(a.run) if a.run else menu()
    except KeyboardInterrupt:
        sys.exit("\nInterrupted")


if __name__ == "__main__":
    main()
