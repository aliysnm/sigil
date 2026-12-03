#!/usr/bin/env python3
"""Sigil passive OSINT research engine for multi-clue, public-only investigations.

Runs as a background job orchestrated by the host agent:
- Bulk multi-site HTTP probes (WhatsMyName, domain web probes, Office metadata) execute
  inside the isolated sandbox container via /opt/sigil/osint_scan.py.
- Structured public API lookups (optional Serper search, DoH DNS, RDAP, TCP WHOIS, crt.sh,
  Shodan InternetDB, RIPEstat, Gravatar, OpenPGP, GitHub, GitLab, Reddit, Keybase,
  Hacker News, Dev.to, PyPI, npm, Docker Hub, HuggingFace, Wikimedia, phonenumbers) run on
  the host.
- Completed Markdown reports are written atomically to REPORTS_ROOT (mounted read-only at
  CONTAINER_REPORT_DIR inside the sandbox).
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import time
import unicodedata
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx


def _load_timezone() -> ZoneInfo | timezone:
    tz_name = os.getenv("SIGIL_TIMEZONE", "UTC").strip() or "UTC"
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


TZ = _load_timezone()
REPORTS_ROOT = os.getenv("OSINT_REPORTS_HOST_DIR", "./data/osint_reports")
CACHE_ROOT = os.getenv("OSINT_CACHE_DIR", "./data/osint_cache")
WMN_CACHE_PATH = os.path.join(CACHE_ROOT, "wmn-data.json")
WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
TOR_CACHE_PATH = os.path.join(CACHE_ROOT, "tor-exits.txt")
FEODO_CACHE_PATH = os.path.join(CACHE_ROOT, "feodo-ips.txt")
CONTAINER_NAME = os.getenv("SANDBOX_CONTAINER_NAME", "sigil-sandbox")
CONTAINER_REPORT_DIR = "/workspace/osint-reports"
DEFAULT_SERPER_GL = os.getenv("OSINT_SERPER_GL", "us").strip() or "us"
DEFAULT_SERPER_HL = os.getenv("OSINT_SERPER_HL", "en").strip() or "en"
DEFAULT_PHONE_REGION = os.getenv("OSINT_DEFAULT_PHONE_REGION", "US").strip().upper() or "US"
WIKIPEDIA_DEFAULT_LANG = os.getenv("WIKIPEDIA_DEFAULT_LANG", "en").strip().lower() or "en"

UA = "Sigil-OSINT/1.0 (+public-open-source-research)"
FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com",
    "proton.me", "protonmail.com", "pm.me", "yandex.com", "yandex.ru",
    "aol.com", "mail.com", "zoho.com", "gmx.com", "gmx.net", "tutanota.com", "tuta.io",
    "fastmail.com",
}
DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org",
    "yopmail.com", "sharklasers.com", "trashmail.com", "getnada.com", "dispostable.com",
    "maildrop.cc", "mohmal.com", "throwawaymail.com", "fakeinbox.com", "mintemail.com",
}
LOCAL_TLDS = (".local", ".lan", ".internal", ".home", ".localdomain", ".arpa", ".localhost")
PRIORITY_WMN_SITES = {
    "GitHub", "GitLab", "Reddit", "Instagram", "X", "Twitter", "TikTok", "YouTube", "Medium",
    "LinkedIn", "Pinterest", "Twitch", "Steam", "SteamGroup", "Discord", "Telegram", "Keybase",
    "HackerNews", "HackerOne", "Bugcrowd", "TryHackMe", "HackTheBox", "Dev.to", "Hashnode",
    "StackOverflow", "CodePen", "Replit", "Kaggle", "HuggingFace", "DockerHub", "NPM", "PyPI",
    "Behance", "Dribbble", "DeviantArt", "Flickr", "500px", "Vimeo", "SoundCloud", "Spotify",
    "Bandcamp", "Last.fm", "Goodreads", "Letterboxd", "MyAnimeList", "AniList", "Chess.com",
    "Lichess", "Roblox", "Xbox Gamertag", "PSNProfiles", "Speedrun.com", "Itch.io",
    "Patreon", "Ko-fi", "BuyMeACoffee", "Substack", "Linktree", "About.me", "Gravatar",
    "WordPress", "Blogger", "Tumblr", "Quora", "ProductHunt", "AngelList", "Crunchbase",
    "ORCID", "ResearchGate", "Academia.edu", "SlideShare", "Scribd", "Archive.org",
    "Wikipedia", "Wikidata", "Fiverr", "Upwork", "Freelancer", "Freelance", "ArtStation",
    "Sketchfab", "Thingiverse", "Instructables", "Strava", "Komoot", "Duolingo", "Codecademy",
    "LeetCode", "Codewars", "Codeforces", "AtCoder", "Exercism", "SourceForge", "Bitbucket",
    "Gitee", "Mastodon", "Bluesky", "Threads", "Snapchat", "VK", "OK.ru", "Weibo", "Bilibili",
}
SKIP_WMN_CATS = {"xx", "porn", "adult", "dating"}
WHOIS_TLD_OVERRIDES = {
    "ai": "whois.nic.ai",
    "io": "whois.nic.io",
    "me": "whois.nic.me",
    "dev": "whois.nic.google",
    "app": "whois.nic.google",
    "org": "whois.pir.org",
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
}


class OsintCancelled(Exception):
    """Raised when an active OSINT investigation is cancelled."""


def _fold(s: str) -> str:
    raw = (s or "").lower().replace("ı", "i")
    norm = unicodedata.normalize("NFKD", raw)
    return "".join(ch for ch in norm if not unicodedata.combining(ch))


def _slug(s: str) -> str:
    f = _fold(s)
    f = re.sub(r"[^a-z0-9]+", "_", f).strip("_")
    return (f or "target")[:40]


def parse_multi(raw: str, limit: int = 5) -> list:
    """Split a comma-, semicolon-, or newline-delimited clue string into deduplicated items."""
    if not raw:
        return []
    seen, out = set(), []
    for part in re.split(r"[\n,;]+", str(raw)):
        v = part.strip()
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out.append(v)
            if len(out) >= limit:
                break
    return out


def is_private_or_local_ip(val: str) -> bool:
    """Return True if val is a private, loopback, link-local, multicast, reserved, unspecified, or CGNAT IP."""
    try:
        ip = ipaddress.ip_address(val.strip())
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def is_valid_public_ip(val: str) -> tuple[bool, str]:
    """Validate that val is a syntactically valid, publicly routable IP address."""
    s = (val or "").strip()
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return False, f"invalid IP address: {s}"
    if is_private_or_local_ip(s):
        return False, f"private or local IP addresses cannot be scanned: {s}"
    return True, s


def is_valid_public_domain(val: str) -> tuple[bool, str]:
    """Validate and normalize a public domain name, rejecting local TLDs and raw IP addresses."""
    s = (val or "").strip().lower()
    s = re.sub(r"^https?://", "", s).split("/")[0].split(":")[0].strip(".")
    if not s or "." not in s or len(s) > 253:
        return False, f"invalid domain name: {val}"
    if s == "localhost" or any(s.endswith(t) for t in LOCAL_TLDS):
        return False, f"local domain names cannot be scanned: {s}"
    try:
        ipaddress.ip_address(s)
        return False, f"IP address provided instead of a domain name: {s}"
    except ValueError:
        pass
    if not re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", s):
        return False, f"invalid domain format: {s}"
    return True, s


def _http_get_json(url: str, headers: dict | None = None, timeout: float = 12.0, params: dict | None = None):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    with httpx.Client(follow_redirects=True, timeout=timeout, headers=h) as c:
        r = c.get(url, params=params)
        if r.status_code != 200:
            return None, r.status_code
        return r.json(), 200


def _http_get_text(url: str, headers: dict | None = None, timeout: float = 12.0, params: dict | None = None):
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    with httpx.Client(follow_redirects=True, timeout=timeout, headers=h) as c:
        r = c.get(url, params=params)
        if r.status_code != 200:
            return None, r.status_code
        return r.text, 200


def _doh_query(name: str, qtype: str) -> list:
    """Resolve DNS records passively via Google DNS-over-HTTPS."""
    try:
        data, code = _http_get_json("https://dns.google/resolve", params={"name": name, "type": qtype}, timeout=8.0)
        if code != 200 or not isinstance(data, dict):
            return []
        return [a.get("data", "").strip('"') for a in (data.get("Answer") or []) if a.get("data")]
    except Exception:
        return []


def _serper_search(
    query: str,
    serper_api_key: str,
    kind: str = "search",
    num: int = 10,
    gl: str = DEFAULT_SERPER_GL,
    hl: str = DEFAULT_SERPER_HL,
) -> list:
    """Query Serper web or news search if an API key is configured; otherwise return an empty list."""
    if not serper_api_key or not query.strip():
        return []
    url = "https://google.serper.dev/news" if kind == "news" else "https://google.serper.dev/search"
    payload = json.dumps({"q": query, "num": num, "gl": gl, "hl": hl}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"X-API-KEY": serper_api_key, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        items = data.get("news" if kind == "news" else "organic") or []
        out = []
        for it in items[:num]:
            lnk = (it.get("link") or "").strip()
            if not lnk or "google.com/goto?" in lnk:
                continue
            out.append({
                "title": html.unescape((it.get("title") or "").strip()),
                "link": lnk,
                "snippet": html.unescape((it.get("snippet") or "").strip()),
                "date": (it.get("date") or "").strip(),
                "source": (it.get("source") or "").strip(),
                "query": query,
            })
        return out
    except Exception:
        return []


def _load_wmn_sites(depth: str) -> list:
    """Load and cache the WhatsMyName site catalog, filtering by category and scan depth."""
    os.makedirs(CACHE_ROOT, exist_ok=True)
    need_fetch = True
    if os.path.exists(WMN_CACHE_PATH):
        age = time.time() - os.path.getmtime(WMN_CACHE_PATH)
        if age < 7 * 86400 and os.path.getsize(WMN_CACHE_PATH) > 50_000:
            need_fetch = False
    if need_fetch:
        try:
            txt, code = _http_get_text(WMN_URL, timeout=20.0)
            if code == 200 and txt and len(txt) > 50_000:
                tmp = WMN_CACHE_PATH + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(txt)
                os.replace(tmp, WMN_CACHE_PATH)
        except Exception:
            pass
    if not os.path.exists(WMN_CACHE_PATH):
        return []
    try:
        with open(WMN_CACHE_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    sites = []
    for s in data.get("sites") or []:
        if not s.get("uri_check") or "{account}" not in s["uri_check"]:
            continue
        cat = (s.get("cat") or "misc").lower()
        if cat in SKIP_WMN_CATS:
            continue
        sites.append(s)
    if (depth or "").lower() in ("fast", "quick"):
        prio = [s for s in sites if s.get("name") in PRIORITY_WMN_SITES]
        if len(prio) < 90:
            seen = {s.get("name") for s in prio}
            for s in sites:
                if s.get("name") not in seen and (s.get("cat") or "").lower() in ("social", "coding", "tech", "business", "gaming"):
                    prio.append(s)
                    seen.add(s.get("name"))
                if len(prio) >= 120:
                    break
        return prio
    return sites


def _run_sandbox_helper(spec: dict, job: dict, on_progress=None, timeout: int = 180) -> dict:
    """Execute /opt/sigil/osint_scan.py inside the sandbox container with live progress and instant cancellation."""
    proc = subprocess.Popen(
        ["docker", "exec", "-i", CONTAINER_NAME, "python3", "/opt/sigil/osint_scan.py"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    job["_proc"] = proc
    try:
        if proc.stdin is not None:
            proc.stdin.write(json.dumps(spec, ensure_ascii=False))
            proc.stdin.close()
    except Exception:
        pass

    deadline = time.time() + timeout
    final_obj = {}
    try:
        while True:
            if job.get("cancel"):
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                raise OsintCancelled("cancelled")
            if time.time() > deadline:
                proc.kill()
                raise TimeoutError("sandbox OSINT scanner timed out")
            line = proc.stdout.readline() if proc.stdout is not None else ""
            if not line:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if obj.get("type") == "progress":
                if on_progress:
                    on_progress(obj)
            else:
                final_obj = obj
    finally:
        job["_proc"] = None
        if proc.poll() is None:
            proc.kill()
    return final_obj


def _rich_username_apis(username: str, check_cancel) -> list:
    """Query free, no-key, structured public APIs and public profile endpoints for a username."""
    u_enc = urllib.parse.quote(username, safe="")
    profiles = []

    def q_github():
        data, code = _http_get_json(f"https://api.github.com/users/{u_enc}", headers={"Accept": "application/vnd.github+json"})
        if code != 200 or not isinstance(data, dict) or not data.get("login"):
            return None
        info = {
            "platform": "GitHub",
            "url": data.get("html_url", f"https://github.com/{username}"),
            "display_name": data.get("name") or "",
            "bio": (data.get("bio") or "").strip(),
            "company": data.get("company") or "",
            "location": data.get("location") or "",
            "blog": data.get("blog") or "",
            "twitter": data.get("twitter_username") or "",
            "public_email": data.get("email") or "",
            "created_at": (data.get("created_at") or "")[:10],
            "stats": f"{data.get('public_repos', 0)} repos, {data.get('followers', 0)} followers",
            "extra": [],
        }
        repos, rc = _http_get_json(f"https://api.github.com/users/{u_enc}/repos", params={"sort": "updated", "per_page": 6})
        if rc == 200 and isinstance(repos, list) and repos:
            top = [f"{r.get('name')} ({r.get('language') or '-'}, ★{r.get('stargazers_count', 0)})" for r in repos[:6]]
            info["extra"].append("Recent repos: " + ", ".join(top))
        orgs, oc = _http_get_json(f"https://api.github.com/users/{u_enc}/orgs")
        if oc == 200 and isinstance(orgs, list) and orgs:
            info["extra"].append("Organizations: " + ", ".join(o.get("login", "") for o in orgs[:8] if o.get("login")))
        events, ec = _http_get_json(f"https://api.github.com/users/{u_enc}/events/public", params={"per_page": 10})
        if ec == 200 and isinstance(events, list):
            commit_authors = set()
            for ev in events:
                for cm in ((ev.get("payload") or {}).get("commits") or []):
                    au = cm.get("author") or {}
                    nm, em = (au.get("name") or "").strip(), (au.get("email") or "").strip()
                    if em and "noreply.github.com" not in em.lower():
                        commit_authors.add(f"{nm} <{em}>" if nm else em)
                    elif nm:
                        commit_authors.add(nm)
            if commit_authors:
                info["extra"].append("Public commit authors: " + ", ".join(sorted(commit_authors)[:5]))
        return info

    def q_gitlab():
        data, code = _http_get_json("https://gitlab.com/api/v4/users", params={"username": username})
        if code != 200 or not isinstance(data, list) or not data:
            return None
        u = data[0]
        return {
            "platform": "GitLab",
            "url": u.get("web_url", f"https://gitlab.com/{username}"),
            "display_name": u.get("name") or "",
            "bio": "",
            "location": "",
            "created_at": "",
            "stats": f"state: {u.get('state', '')}",
            "extra": [],
        }

    def q_reddit():
        data, code = _http_get_json(f"https://www.reddit.com/user/{u_enc}/about.json", headers={"User-Agent": "SigilOSINT/1.0 (public lookup)"})
        if code != 200 or not isinstance(data, dict) or not (data.get("data") or {}).get("name"):
            return None
        d = data["data"]
        created = datetime.fromtimestamp(d["created_utc"], tz=TZ).strftime("%Y-%m-%d") if d.get("created_utc") else ""
        sub_bio = ((d.get("subreddit") or {}).get("public_description") or "").strip()
        sub_title = ((d.get("subreddit") or {}).get("title") or "").strip()
        extra = []
        posts, pc = _http_get_json(
            f"https://www.reddit.com/user/{u_enc}/overview.json",
            params={"limit": 10},
            headers={"User-Agent": "SigilOSINT/1.0 (public lookup)"},
        )
        if pc == 200 and isinstance(posts, dict):
            subs = sorted({c.get("data", {}).get("subreddit", "") for c in (posts.get("data", {}).get("children") or []) if c.get("data", {}).get("subreddit")})
            if subs:
                extra.append("Active subreddits: " + ", ".join("r/" + s for s in subs[:10]))
        return {
            "platform": "Reddit",
            "url": f"https://www.reddit.com/user/{d['name']}",
            "display_name": sub_title,
            "bio": sub_bio,
            "created_at": created,
            "stats": f"karma: {d.get('total_karma', (d.get('link_karma', 0) + d.get('comment_karma', 0)))}",
            "extra": extra,
        }

    def q_keybase():
        data, code = _http_get_json("https://keybase.io/_/api/1.0/user/lookup.json", params={"usernames": username})
        if code != 200 or not isinstance(data, dict) or not (data.get("them") or []):
            return None
        u = data["them"][0]
        if not u or not u.get("basics"):
            return None
        prof = u.get("profile") or {}
        proofs = []
        for p in ((u.get("proofs_summary") or {}).get("all") or []):
            pt, nm, url = p.get("proof_type", ""), p.get("nametag", ""), p.get("service_url") or p.get("human_url") or ""
            if pt and nm:
                proofs.append(f"{pt}: {nm}" + (f" ({url})" if url else ""))
        return {
            "platform": "Keybase",
            "url": f"https://keybase.io/{u['basics'].get('username', username)}",
            "display_name": prof.get("full_name") or "",
            "bio": (prof.get("bio") or "").strip(),
            "location": prof.get("location") or "",
            "created_at": "",
            "stats": f"{len(proofs)} verified proofs",
            "extra": (["Verified linked accounts: " + "; ".join(proofs[:10])] if proofs else []),
        }

    def q_hn():
        data, code = _http_get_json(f"https://hacker-news.firebaseio.com/v0/user/{u_enc}.json")
        if code != 200 or not isinstance(data, dict) or not data.get("id"):
            return None
        created = datetime.fromtimestamp(data["created"], tz=TZ).strftime("%Y-%m-%d") if data.get("created") else ""
        about = re.sub(r"<[^>]+>", " ", data.get("about") or "").strip()
        return {
            "platform": "Hacker News",
            "url": f"https://news.ycombinator.com/user?id={data['id']}",
            "display_name": data["id"],
            "bio": about[:240],
            "created_at": created,
            "stats": f"karma: {data.get('karma', 0)}",
            "extra": [],
        }

    def q_devto():
        data, code = _http_get_json("https://dev.to/api/users/by_username", params={"url": username})
        if code != 200 or not isinstance(data, dict) or not data.get("username"):
            return None
        extra = []
        for k, lbl in (("github_username", "GitHub"), ("twitter_username", "Twitter/X"), ("website_url", "Website")):
            if data.get(k):
                extra.append(f"{lbl}: {data[k]}")
        return {
            "platform": "Dev.to",
            "url": f"https://dev.to/{data['username']}",
            "display_name": data.get("name") or "",
            "bio": (data.get("summary") or "").strip(),
            "location": data.get("location") or "",
            "created_at": data.get("joined_at") or "",
            "stats": "",
            "extra": extra,
        }

    def q_pypi():
        txt, code = _http_get_text(f"https://pypi.org/user/{u_enc}/")
        if code != 200 or not txt or "author-profile" not in txt:
            return None
        m_name = re.search(r'<h1[^>]*class="[^"]*author-profile__name[^"]*"[^>]*>(.*?)</h1>', txt, re.I | re.S)
        display_name = html.unescape(re.sub(r"<[^>]+>", "", m_name.group(1))).strip() if m_name else ""
        m_joined = re.search(r'<time[^>]+datetime="([^"]+)"', txt, re.I)
        created_at = m_joined.group(1)[:10] if m_joined else ""
        pkgs = []
        for pm in re.finditer(r'<h3[^>]*class="[^"]*package-snippet__title[^"]*"[^>]*>(.*?)</h3>', txt, re.I | re.S):
            pkg_name = html.unescape(re.sub(r"<[^>]+>", "", pm.group(1))).strip()
            if pkg_name and pkg_name not in pkgs:
                pkgs.append(pkg_name)
            if len(pkgs) >= 6:
                break
        return {
            "platform": "PyPI",
            "url": f"https://pypi.org/user/{u_enc}/",
            "display_name": display_name,
            "bio": "",
            "created_at": created_at,
            "stats": f"{len(pkgs)} packages shown" if pkgs else "",
            "extra": (["Packages: " + ", ".join(pkgs)] if pkgs else []),
        }

    def q_huggingface():
        data, code = _http_get_json(f"https://huggingface.co/api/users/{u_enc}/overview")
        if code != 200 or not isinstance(data, dict) or not data.get("user"):
            return None
        return {
            "platform": "HuggingFace",
            "url": f"https://huggingface.co/{data['user']}",
            "display_name": data.get("fullname") or "",
            "bio": (data.get("details") or "").strip()[:220],
            "stats": f"{data.get('numModels', 0)} models, {data.get('numDatasets', 0)} datasets, {data.get('numSpaces', 0)} spaces",
            "extra": [],
        }

    def q_dockerhub():
        data, code = _http_get_json(f"https://hub.docker.com/v2/users/{u_enc}/")
        if code != 200 or not isinstance(data, dict) or not data.get("username"):
            return None
        return {
            "platform": "Docker Hub",
            "url": f"https://hub.docker.com/u/{data['username']}",
            "display_name": data.get("full_name") or "",
            "bio": "",
            "company": data.get("company") or "",
            "location": data.get("location") or "",
            "created_at": (data.get("date_joined") or "")[:10],
            "stats": "",
            "extra": [],
        }

    def q_npm():
        data, code = _http_get_json("https://registry.npmjs.org/-/v1/search", params={"text": f"maintainer:{username}", "size": 5})
        if code != 200 or not isinstance(data, dict) or not (data.get("objects") or []):
            return None
        pkgs = [o.get("package", {}).get("name", "") for o in data["objects"][:5] if o.get("package", {}).get("name")]
        if not pkgs:
            return None
        return {
            "platform": "npm",
            "url": f"https://www.npmjs.com/~{username}",
            "display_name": username,
            "bio": "",
            "stats": f"{data.get('total', len(pkgs))} packages",
            "extra": ["Packages: " + ", ".join(pkgs)],
        }

    def q_gravatar_slug():
        data, code = _http_get_json(f"https://gravatar.com/{u_enc}.json")
        if code != 200 or not isinstance(data, dict) or not (data.get("entry") or []):
            return None
        e = data["entry"][0]
        accs = [f"{a.get('shortname')}: {a.get('url')}" for a in (e.get("accounts") or []) if a.get("url")]
        return {
            "platform": "Gravatar",
            "url": e.get("profileUrl") or f"https://gravatar.com/{username}",
            "display_name": e.get("displayName") or "",
            "bio": (e.get("aboutMe") or "").strip(),
            "location": e.get("currentLocation") or "",
            "stats": f"{len(accs)} linked accounts" if accs else "",
            "extra": (["Linked accounts: " + "; ".join(accs[:8])] if accs else []),
        }

    funcs = [q_github, q_gitlab, q_reddit, q_keybase, q_hn, q_devto, q_pypi, q_huggingface, q_dockerhub, q_npm, q_gravatar_slug]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(fn) for fn in funcs]
        for fut in concurrent.futures.as_completed(futs):
            check_cancel()
            try:
                res = fut.result()
                if res:
                    profiles.append(res)
            except Exception:
                pass
    return profiles


def _investigate_email(email: str, serper_api_key: str, check_cancel) -> dict:
    """Perform passive email infrastructure, Gravatar, OpenPGP, GitHub, and public web mention checks."""
    em = email.strip().lower()
    out = {
        "email": em,
        "valid_syntax": bool(re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", em)),
        "domain": "",
        "local_part": "",
        "is_free_provider": False,
        "is_disposable": False,
        "mx": [],
        "provider": "",
        "spf": "",
        "dmarc": "",
        "gravatar": None,
        "pgp": [],
        "github_users": [],
        "web_mentions": [],
    }
    if not out["valid_syntax"]:
        return out
    local, domain = em.split("@", 1)
    out["local_part"] = local
    out["domain"] = domain
    out["is_free_provider"] = domain in FREE_MAIL_DOMAINS
    out["is_disposable"] = domain in DISPOSABLE_DOMAINS

    check_cancel()
    mx_raw = _doh_query(domain, "MX")
    out["mx"] = mx_raw[:8]
    mx_join = " ".join(mx_raw).lower()
    if "google" in mx_join or "gmail" in mx_join:
        out["provider"] = "Google Workspace / Gmail"
    elif "outlook" in mx_join or "protection.outlook" in mx_join:
        out["provider"] = "Microsoft 365 / Outlook"
    elif "protonmail" in mx_join:
        out["provider"] = "Proton Mail"
    elif "yandex" in mx_join:
        out["provider"] = "Yandex Mail"
    elif "icloud" in mx_join or "me.com" in mx_join:
        out["provider"] = "Apple iCloud"
    elif "zoho" in mx_join:
        out["provider"] = "Zoho Mail"
    elif "fastmail" in mx_join:
        out["provider"] = "Fastmail"
    elif mx_raw:
        out["provider"] = "Custom / other mail server"

    txts = _doh_query(domain, "TXT")
    for t in txts:
        if "v=spf1" in t.lower():
            out["spf"] = t[:240]
            break
    dmarcs = _doh_query(f"_dmarc.{domain}", "TXT")
    for t in dmarcs:
        if "v=dmarc1" in t.lower():
            out["dmarc"] = t[:240]
            break

    check_cancel()
    md5_h = hashlib.md5(em.encode("utf-8")).hexdigest()
    sha_h = hashlib.sha256(em.encode("utf-8")).hexdigest()
    try:
        gdata, gcode = _http_get_json(f"https://gravatar.com/{md5_h}.json", timeout=8.0)
        if gcode == 200 and isinstance(gdata, dict) and gdata.get("entry"):
            e = gdata["entry"][0]
            out["gravatar"] = {
                "url": e.get("profileUrl") or f"https://gravatar.com/{md5_h}",
                "display_name": e.get("displayName") or "",
                "username": e.get("preferredUsername") or "",
                "bio": (e.get("aboutMe") or "").strip(),
                "location": e.get("currentLocation") or "",
                "accounts": [f"{a.get('shortname')}: {a.get('url')}" for a in (e.get("accounts") or []) if a.get("url")][:8],
                "urls": [u.get("value") for u in (e.get("urls") or []) if u.get("value")][:6],
            }
        else:
            with httpx.Client(timeout=6.0, headers={"User-Agent": UA}) as c:
                r = c.head(f"https://gravatar.com/avatar/{sha_h}?d=404")
                if r.status_code == 200:
                    out["gravatar"] = {
                        "url": f"https://gravatar.com/avatar/{sha_h}",
                        "display_name": "(avatar registered only)",
                        "username": "",
                        "bio": "",
                        "location": "",
                        "accounts": [],
                        "urls": [],
                    }
    except Exception:
        pass

    check_cancel()
    try:
        txt, code = _http_get_text("https://keys.openpgp.org/vks/v1/by-email/" + urllib.parse.quote(em, safe=""), timeout=8.0)
        if code == 200 and txt and "BEGIN PGP PUBLIC KEY" in txt:
            out["pgp"].append({
                "server": "keys.openpgp.org",
                "info": "Verified public PGP key available",
                "url": f"https://keys.openpgp.org/search?q={urllib.parse.quote(em)}",
            })
    except Exception:
        pass
    try:
        txt, code = _http_get_text(
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"search": em, "op": "index", "options": "mr"},
            timeout=10.0,
        )
        if code == 200 and txt:
            uids = []
            keys = []
            for ln in txt.splitlines():
                if ln.startswith("pub:"):
                    parts = ln.split(":")
                    if len(parts) >= 5:
                        ts = datetime.fromtimestamp(int(parts[4]), tz=TZ).strftime("%Y-%m-%d") if parts[4].isdigit() else ""
                        keys.append(f"{parts[1][-16:]} ({ts})")
                elif ln.startswith("uid:"):
                    parts = ln.split(":")
                    if len(parts) >= 2:
                        uids.append(urllib.parse.unquote(parts[1]))
            if keys or uids:
                out["pgp"].append({
                    "server": "keyserver.ubuntu.com",
                    "info": f"Keys: {', '.join(keys[:3])} | UIDs: {', '.join(uids[:4])}",
                    "url": f"https://keyserver.ubuntu.com/pks/lookup?search={urllib.parse.quote(em)}&op=index",
                })
    except Exception:
        pass

    check_cancel()
    try:
        gh, code = _http_get_json("https://api.github.com/search/users", params={"q": f"{em} in:email"}, timeout=10.0)
        if code == 200 and isinstance(gh, dict):
            for it in (gh.get("items") or [])[:5]:
                out["github_users"].append({"login": it.get("login"), "url": it.get("html_url")})
    except Exception:
        pass

    check_cancel()
    if serper_api_key:
        raw_wm = _serper_search(f'"{em}"', serper_api_key, num=8)
        out["web_mentions"] = [w for w in raw_wm if em in f"{w['title']} {w['snippet']} {w['link']}".lower()]
    return out


def _investigate_phone(raw_phone: str, serper_api_key: str, extra_clues: list, check_cancel) -> dict:
    """Parse phone metadata via phonenumbers and search strictly public web mentions."""
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone as pn_tz

    cleaned = raw_phone.strip()
    out = {
        "input": cleaned,
        "valid": False,
        "possible": False,
        "e164": "",
        "international": "",
        "national": "",
        "country_code": "",
        "region": "",
        "type": "",
        "original_carrier": "",
        "timezones": [],
        "web_mentions": [],
        "cross_mentions": [],
    }
    try:
        num = phonenumbers.parse(cleaned, None if cleaned.startswith("+") else DEFAULT_PHONE_REGION)
        out["possible"] = phonenumbers.is_possible_number(num)
        out["valid"] = phonenumbers.is_valid_number(num)
        out["e164"] = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
        out["international"] = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        out["national"] = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
        out["country_code"] = f"+{num.country_code}"
        out["region"] = geocoder.description_for_number(num, "en") or ""
        out["original_carrier"] = carrier.name_for_number(num, "en") or ""
        out["timezones"] = list(pn_tz.time_zones_for_number(num) or [])
        tmap = {
            phonenumbers.PhoneNumberType.MOBILE: "Mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed line",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Toll-free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium rate",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal number",
            phonenumbers.PhoneNumberType.UAN: "Universal access number (UAN)",
        }
        out["type"] = tmap.get(phonenumbers.number_type(num), "Other / Unknown")
    except Exception as e:
        out["error"] = f"could not parse phone number: {e}"
        return out

    check_cancel()
    if serper_api_key and out["possible"]:
        forms = []
        for f in (out["international"], out["national"], out["e164"]):
            if f and f not in forms:
                forms.append(f)
        if out["national"]:
            no_zero = out["national"].lstrip("0").strip()
            if no_zero and no_zero not in forms:
                forms.append(no_zero)
        digits_all = re.sub(r"\D", "", out["e164"] or cleaned)
        tail = digits_all[-10:] if len(digits_all) >= 10 else digits_all[-7:]

        def _has_phone(item):
            blob_d = re.sub(r"\D", "", f"{item['title']} {item['snippet']} {item['link']}")
            return bool(tail) and tail in blob_d

        q = " OR ".join(f'"{f}"' for f in forms[:3])
        out["web_mentions"] = [w for w in _serper_search(q, serper_api_key, num=8) if _has_phone(w)]
        for clue in extra_clues[:2]:
            check_cancel()
            cm = [w for w in _serper_search(f'({q}) "{clue}"', serper_api_key, num=5) if _has_phone(w)]
            out["cross_mentions"].extend(cm)
    return out


def _investigate_full_name(
    full_name: str,
    extra_context: str,
    usernames: list,
    emails: list,
    domains: list,
    serper_api_key: str,
    check_cancel,
) -> dict:
    """Query Wikipedia, Wikidata, and optional Serper searches for a full name and cross-clues."""
    out = {
        "name": full_name,
        "wikipedia": [],
        "wikidata": [],
        "general_web": [],
        "profiles_web": [],
        "academic_docs": [],
        "news": [],
        "cross_queries": [],
    }

    wiki_langs = [WIKIPEDIA_DEFAULT_LANG]
    if "en" not in wiki_langs:
        wiki_langs.append("en")

    for lang in wiki_langs:
        check_cancel()
        try:
            data, code = _http_get_json(
                f"https://{lang}.wikipedia.org/w/api.php",
                params={"action": "query", "list": "search", "srsearch": f'"{full_name}"', "srlimit": 3, "format": "json"},
                timeout=8.0,
            )
            if code == 200 and isinstance(data, dict):
                for s in (data.get("query", {}).get("search") or [])[:3]:
                    title = s.get("title", "")
                    if _fold(full_name) in _fold(title) or _fold(full_name) in _fold(s.get("snippet", "")):
                        snip = re.sub(r"<[^>]+>", "", s.get("snippet", ""))
                        out["wikipedia"].append({
                            "lang": lang,
                            "title": title,
                            "snippet": snip[:220],
                            "url": f"https://{lang}.wikipedia.org/wiki/{urllib.parse.quote(title.replace(' ', '_'))}",
                        })
        except Exception:
            pass

    check_cancel()
    try:
        wd, code = _http_get_json(
            "https://www.wikidata.org/w/api.php",
            params={
                "action": "wbsearchentities",
                "search": full_name,
                "language": WIKIPEDIA_DEFAULT_LANG,
                "uselang": WIKIPEDIA_DEFAULT_LANG,
                "limit": 3,
                "format": "json",
            },
            timeout=8.0,
        )
        if code == 200 and isinstance(wd, dict):
            for it in (wd.get("search") or [])[:3]:
                out["wikidata"].append({
                    "id": it.get("id", ""),
                    "label": it.get("label", ""),
                    "description": it.get("description", ""),
                    "url": it.get("concepturi") or f"https://www.wikidata.org/wiki/{it.get('id', '')}",
                })
    except Exception:
        pass

    if not serper_api_key:
        return out

    ctx = f" {extra_context.strip()}" if (extra_context or "").strip() else ""
    queries = [
        ("general_web", f'"{full_name}"{ctx}', "search", 10),
        (
            "profiles_web",
            f'"{full_name}" (site:linkedin.com/in OR site:github.com OR site:x.com OR site:twitter.com OR site:instagram.com OR site:youtube.com OR site:medium.com OR site:facebook.com){ctx}',
            "search",
            10,
        ),
        (
            "academic_docs",
            f'"{full_name}" (site:scholar.google.com OR site:orcid.org OR site:researchgate.net OR site:academia.edu OR filetype:pdf){ctx}',
            "search",
            8,
        ),
        ("news", f'"{full_name}"{ctx}', "news", 8),
    ]
    for key, q, kind, num in queries:
        check_cancel()
        out[key] = _serper_search(q, serper_api_key, kind=kind, num=num)

    cross_targets = []
    for u in usernames[:3]:
        cross_targets.append(f'"{full_name}" "{u}"')
    for em in emails[:2]:
        cross_targets.append(f'"{full_name}" "{em}"')
    for dom in domains[:2]:
        cross_targets.append(f'"{full_name}" site:{dom}')
    for q in cross_targets:
        check_cancel()
        hits = _serper_search(q, serper_api_key, num=5)
        out["cross_queries"].extend(hits)
    return out


def _whois_tcp(server: str, query: str, timeout: float = 8.0) -> str:
    """Execute a raw TCP port-43 WHOIS query capped at 200 KB."""
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode("utf-8"))
        chunks = []
        total = 0
        while total < 200_000:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _whois_lookup(domain: str) -> dict:
    """Authoritative TCP port-43 WHOIS lookup with IANA discovery and thin-WHOIS registrar referral."""
    d = domain.strip().lower().rstrip(".")
    tld = d.rsplit(".", 1)[-1] if "." in d else ""
    server = WHOIS_TLD_OVERRIDES.get(tld, "")
    if not server:
        try:
            iana = _whois_tcp("whois.iana.org", d, timeout=7.0)
            m = re.search(r"(?im)^(?:refer|whois):\s*(\S+)", iana)
            if m:
                server = m.group(1).strip()
        except Exception:
            pass
    if not server:
        return {}

    raw = ""
    servers_queried = [server]
    try:
        raw = _whois_tcp(server, d, timeout=8.0)
    except Exception as e:
        return {"server": server, "error": str(e)[:160]}

    m_ref = re.search(r"(?im)^\s*Registrar WHOIS Server:\s*(\S+)", raw)
    if m_ref:
        ref_srv = m_ref.group(1).strip().removeprefix("http://").removeprefix("https://").split("/")[0]
        if ref_srv and ref_srv.lower() != server.lower() and "." in ref_srv:
            try:
                raw2 = _whois_tcp(ref_srv, d, timeout=8.0)
                if raw2 and len(raw2) > 80:
                    servers_queried.append(ref_srv)
                    raw = raw + "\n\n--- Registrar WHOIS (" + ref_srv + ") ---\n" + raw2
            except Exception:
                pass

    def first_match(patterns):
        for pat in patterns:
            m = re.search(pat, raw, re.I | re.M)
            if m and m.group(1).strip():
                return m.group(1).strip()[:160]
        return ""

    ns_list = []
    for m in re.finditer(r"(?im)^\s*(?:Name Server|nserver|Nameserver):\s*(\S+)", raw):
        v = m.group(1).strip().rstrip(".").lower()
        if v and v not in ns_list:
            ns_list.append(v)
    m_ds = re.search(r"(?is)\*\*\s*Domain Servers:\s*\n(.*?)(?:\n\s*\n|\*\*|$)", raw)
    if m_ds:
        for ln in m_ds.group(1).splitlines():
            tok = ln.strip().split()[0].rstrip(".").lower() if ln.strip() else ""
            if tok and "." in tok and tok not in ns_list:
                ns_list.append(tok)

    statuses = []
    for m in re.finditer(r"(?im)^\s*(?:Domain Status|Status):\s*([^\r\n]+)", raw):
        v = m.group(1).strip().split()[0]
        if v and v not in statuses:
            statuses.append(v)

    reg_org = first_match([
        r"^\s*Registrant Organization:\s*(.+)$",
        r"^\s*Registrant Name:\s*(.+)$",
        r"^\s*Holder:\s*(.+)$",
    ])
    if not reg_org:
        m_reg = re.search(r"(?is)\*\*\s*Registrant:\s*\n\s*([^\r\n]+)", raw)
        if m_reg and "hidden upon user request" not in m_reg.group(1).lower():
            reg_org = m_reg.group(1).strip()[:160]

    clean_lines = [
        ln.strip() for ln in raw.splitlines()
        if ln.strip() and not ln.strip().startswith(("%", "#", ">>>", "NOTICE:", "TERMS OF USE:", "For more information"))
    ]
    return {
        "servers": servers_queried,
        "registrar": first_match([
            r"^\s*Registrar:\s*(.+)$",
            r"^\s*Sponsoring Registrar:\s*(.+)$",
            r"^\s*Organization Name\s*:\s*(.+)$",
        ]),
        "registrant_org": reg_org,
        "registrant_country": first_match([r"^\s*Registrant Country:\s*(.+)$"]),
        "created": first_match([
            r"^\s*(?:Creation Date|Created On|Created|Registered on|Registration Time)\.*:\s*(.+)$",
        ]).rstrip("."),
        "expires": first_match([
            r"^\s*(?:Registry Expiry Date|Registrar Registration Expiration Date|Expires On|Expiry Date|Expiration Time)\.*:\s*(.+)$",
        ]).rstrip("."),
        "updated": first_match([
            r"^\s*(?:Updated Date|Last Updated|Changed|Modified)\.*:\s*(.+)$",
        ]).rstrip("."),
        "abuse_email": first_match([r"^\s*Registrar Abuse Contact Email:\s*(\S+)$"]),
        "dnssec": first_match([r"^\s*DNSSEC:\s*(.+)$"]),
        "nameservers": ns_list[:10],
        "statuses": statuses[:8],
        "raw_excerpt": "\n".join(clean_lines[:35])[:2200],
    }


def _investigate_domain(domain: str, job: dict, check_cancel) -> dict:
    """Collect DoH DNS, RDAP, WHOIS, crt.sh, TLS SANs, sandbox web metadata, Wayback, and URLScan data."""
    out = {
        "domain": domain,
        "dns": {},
        "rdap": {},
        "whois": {},
        "crt_subdomains": [],
        "crt_count": 0,
        "tls": {},
        "web": {},
        "wayback": {},
        "urlscan": [],
    }
    check_cancel()
    for qt in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "CAA", "SOA"):
        vals = _doh_query(domain, qt)
        if vals:
            out["dns"][qt] = vals[:15]
    dmarc = _doh_query(f"_dmarc.{domain}", "TXT")
    if dmarc:
        out["dns"]["DMARC"] = dmarc[:3]

    check_cancel()
    try:
        rdap, code = _http_get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", timeout=12.0)
        if code == 200 and isinstance(rdap, dict):
            events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in (rdap.get("events") or []) if e.get("eventAction")}
            ns = [n.get("ldhName") for n in (rdap.get("nameservers") or []) if n.get("ldhName")]
            registrar = ""
            for ent in (rdap.get("entities") or []):
                if "registrar" in (ent.get("roles") or []):
                    vc = ent.get("vcardArray") or []
                    if len(vc) >= 2:
                        for row in vc[1]:
                            if row and row[0] == "fn" and len(row) >= 4:
                                registrar = str(row[3])
                                break
            out["rdap"] = {
                "registrar": registrar,
                "status": rdap.get("status") or [],
                "events": events,
                "nameservers": ns[:8],
            }
    except Exception:
        pass

    check_cancel()
    try:
        out["whois"] = _whois_lookup(domain)
    except Exception as e:
        out["whois"] = {"error": str(e)[:160]}

    check_cancel()
    try:
        crt, code = _http_get_json(f"https://crt.sh/?q=%.{urllib.parse.quote(domain)}&output=json", timeout=15.0)
        if code == 200 and isinstance(crt, list):
            out["crt_count"] = len(crt)
            subs = set()
            for row in crt:
                for nm in (row.get("name_value") or "").splitlines():
                    nm = nm.strip().lower().lstrip("*.")
                    if nm.endswith(domain):
                        subs.add(nm)
            out["crt_subdomains"] = sorted(subs)[:60]
    except Exception:
        pass

    check_cancel()
    try:
        resolved = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
        if resolved and not any(is_private_or_local_ip(info[4][0]) for info in resolved):
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=6.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in (cert.get("issuer") or []))
                    sans = [v for k, v in (cert.get("subjectAltName") or []) if k == "DNS"]
                    out["tls"] = {
                        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "",
                        "not_before": cert.get("notBefore", ""),
                        "not_after": cert.get("notAfter", ""),
                        "sans": sans[:25],
                    }
    except Exception:
        pass

    check_cancel()
    try:
        out["web"] = _run_sandbox_helper({"mode": "domain_web", "domain": domain}, job, timeout=30)
    except OsintCancelled:
        raise
    except Exception as e:
        out["web"] = {"error": str(e)[:160]}

    check_cancel()
    try:
        wb, code = _http_get_json(
            "https://web.archive.org/cdx/search/cdx",
            params={"url": domain, "output": "json", "fl": "timestamp,statuscode,original", "collapse": "timestamp:6", "limit": 50},
            timeout=12.0,
        )
        if code == 200 and isinstance(wb, list) and len(wb) > 1:
            rows = wb[1:]
            first_ts = rows[0][0]
            last_ts = rows[-1][0]
            out["wayback"] = {
                "samples": len(rows),
                "first": f"{first_ts[:4]}-{first_ts[4:6]}-{first_ts[6:8]}",
                "last": f"{last_ts[:4]}-{last_ts[4:6]}-{last_ts[6:8]}",
                "url": f"https://web.archive.org/web/*/{domain}",
            }
    except Exception:
        pass

    check_cancel()
    try:
        us, code = _http_get_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}", "size": 5}, timeout=10.0)
        if code == 200 and isinstance(us, dict):
            for r in (us.get("results") or [])[:5]:
                page = r.get("page") or {}
                task = r.get("task") or {}
                out["urlscan"].append({
                    "time": (task.get("time") or "")[:10],
                    "ip": page.get("ip", ""),
                    "asnname": page.get("asnname", ""),
                    "country": page.get("country", ""),
                    "report": r.get("result", "").replace("/api/v1/result/", "/result/"),
                })
    except Exception:
        pass
    return out


def _cached_ip_set(path: str, url: str, max_age: int = 86400) -> set:
    """Download and cache a newline-delimited public IP feed atomically."""
    os.makedirs(CACHE_ROOT, exist_ok=True)
    if not os.path.exists(path) or (time.time() - os.path.getmtime(path)) > max_age:
        try:
            txt, code = _http_get_text(url, timeout=15.0)
            if code == 200 and txt:
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(txt)
                os.replace(tmp, path)
        except Exception:
            pass
    if not os.path.exists(path):
        return set()
    ips = set()
    try:
        with open(path, encoding="utf-8") as f:
            for ln in f:
                s = ln.strip()
                if s and not s.startswith("#"):
                    ips.add(s.split()[0])
    except Exception:
        pass
    return ips


def _investigate_ip(ip_str: str, check_cancel) -> dict:
    """Inspect a public IP using Shodan InternetDB, RDAP, RIPEstat, reverse DNS, IP geolocation, and public threat lists."""
    out = {
        "ip": ip_str,
        "internetdb": {},
        "rdap": {},
        "ripestat": {},
        "ptr": [],
        "geo": {},
        "threat_flags": [],
    }
    check_cancel()
    try:
        idb, code = _http_get_json(f"https://internetdb.shodan.io/{ip_str}", timeout=10.0)
        if code == 200 and isinstance(idb, dict):
            out["internetdb"] = idb
    except Exception:
        pass

    check_cancel()
    try:
        rdap, code = _http_get_json(f"https://rdap.org/ip/{ip_str}", timeout=10.0)
        if code == 200 and isinstance(rdap, dict):
            out["rdap"] = {
                "name": rdap.get("name", ""),
                "handle": rdap.get("handle", ""),
                "country": rdap.get("country", ""),
                "cidr": f"{rdap.get('startAddress', '')} - {rdap.get('endAddress', '')}".strip(" -"),
                "type": rdap.get("type", ""),
            }
    except Exception:
        pass

    check_cancel()
    try:
        rs, code = _http_get_json("https://stat.ripe.net/data/network-info/data.json", params={"resource": ip_str}, timeout=10.0)
        if code == 200 and isinstance(rs, dict) and isinstance(rs.get("data"), dict):
            d = rs["data"]
            out["ripestat"] = {"asns": d.get("asns") or [], "prefix": d.get("prefix") or ""}
    except Exception:
        pass

    check_cancel()
    try:
        rev = ipaddress.ip_address(ip_str).reverse_pointer
        out["ptr"] = _doh_query(rev, "PTR")
    except Exception:
        pass

    check_cancel()
    try:
        geo, code = _http_get_json(
            f"http://ip-api.com/json/{ip_str}",
            params={"fields": "status,country,regionName,city,isp,org,as,hosting,proxy,mobile"},
            timeout=8.0,
        )
        if code == 200 and isinstance(geo, dict) and geo.get("status") == "success":
            out["geo"] = geo
    except Exception:
        pass

    check_cancel()
    tor_ips = _cached_ip_set(TOR_CACHE_PATH, "https://check.torproject.org/torbulkexitlist")
    if ip_str in tor_ips:
        out["threat_flags"].append("Tor exit node (check.torproject.org)")
    feodo_ips = _cached_ip_set(FEODO_CACHE_PATH, "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt")
    if ip_str in feodo_ips:
        out["threat_flags"].append("Listed in Feodo Tracker public botnet blocklist (abuse.ch)")
    return out


def _gps_to_decimal(vals, ref):
    try:
        d = float(vals[0])
        m = float(vals[1])
        s = float(vals[2])
        dec = d + m / 60.0 + s / 3600.0
        if str(ref).upper() in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def _investigate_file(host_path: str, container_path: str, job: dict) -> dict:
    """Extract metadata from local image, PDF, Office, or media files without executing untrusted payloads."""
    out = {"file": container_path, "size_bytes": 0, "type": "", "metadata": {}, "gps": None}
    if not host_path or not os.path.exists(host_path) or os.path.isdir(host_path):
        out["error"] = f"file not found: {container_path}"
        return out
    out["size_bytes"] = os.path.getsize(host_path)
    ext = os.path.splitext(host_path)[1].lower()
    out["type"] = ext or "unknown"

    if ext in (".jpg", ".jpeg", ".png", ".webp", ".tiff", ".tif"):
        try:
            from PIL import ExifTags, Image
            with Image.open(host_path) as im:
                out["metadata"]["resolution"] = f"{im.width}x{im.height} ({im.format})"
                exif = im.getexif()
                if exif:
                    tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
                    for k in ("Make", "Model", "Software", "DateTime", "DateTimeOriginal", "DateTimeDigitized", "Artist", "Copyright", "LensModel"):
                        if tags.get(k):
                            out["metadata"][k] = str(tags[k])[:160]
                    try:
                        gps_ifd = exif.get_ifd(0x8825)
                        if gps_ifd:
                            gps_tags = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_ifd.items()}
                            lat = _gps_to_decimal(gps_tags.get("GPSLatitude"), gps_tags.get("GPSLatitudeRef"))
                            lon = _gps_to_decimal(gps_tags.get("GPSLongitude"), gps_tags.get("GPSLongitudeRef"))
                            if lat is not None and lon is not None:
                                out["gps"] = {
                                    "lat": lat,
                                    "lon": lon,
                                    "maps": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
                                }
                    except Exception:
                        pass
                for k, v in (im.info or {}).items():
                    if isinstance(v, (str, int, float)) and k not in ("icc_profile", "exif") and len(str(v)) < 200:
                        out["metadata"][f"info.{k}"] = str(v)
        except Exception as e:
            out["error"] = str(e)[:180]
    elif ext == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(host_path)
            out["metadata"]["page_count"] = str(len(reader.pages))
            md = reader.metadata or {}
            for k, v in md.items():
                if v:
                    out["metadata"][str(k).lstrip("/")] = str(v)[:180]
        except Exception as e:
            out["error"] = str(e)[:180]
    elif ext in (".docx", ".xlsx", ".pptx"):
        try:
            out["metadata"] = _run_sandbox_helper({"mode": "office_meta", "path": container_path}, job, timeout=20)
        except OsintCancelled:
            raise
        except Exception as e:
            out["error"] = str(e)[:180]
    elif ext in (".mp4", ".mov", ".mkv", ".webm", ".avi", ".mp3", ".m4a", ".ogg", ".wav", ".flac"):
        try:
            proc = subprocess.run(
                [
                    "docker",
                    "exec",
                    CONTAINER_NAME,
                    "ffprobe",
                    "-v",
                    "error",
                    "-show_entries",
                    "format_tags:format=duration,format_name",
                    "-of",
                    "json",
                    container_path,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode == 0:
                info = json.loads(proc.stdout or "{}")
                fmt = info.get("format") or {}
                if fmt.get("duration"):
                    out["metadata"]["duration_seconds"] = f"{float(fmt['duration']):.1f}"
                for k, v in (fmt.get("tags") or {}).items():
                    out["metadata"][k] = str(v)[:180]
        except Exception as e:
            out["error"] = str(e)[:180]
    return out


def _cross_correlate(inputs: dict, results: dict) -> dict:
    """Compare all collected public records against provided clues to classify confidence and surface linked clues."""
    high, medium, low = [], [], []
    discovered_clues = {"names": set(), "usernames": set(), "domains": set(), "locations": set(), "emails": set()}

    name_tokens = [t for t in _fold(inputs.get("full_name", "")).split() if len(t) >= 3]
    usernames_l = [u.lower() for u in inputs.get("usernames") or []]
    emails_l = [e.lower() for e in inputs.get("emails") or []]
    domains_l = [d.lower() for d in inputs.get("domains") or []]
    raw_ctx = inputs.get("context") or inputs.get("extra_context") or ""
    ctx_tokens = [t for t in _fold(raw_ctx).split() if len(t) >= 3]

    def match_score(text: str) -> list:
        tf = _fold(text)
        reasons = []
        if name_tokens and all(t in tf for t in name_tokens):
            reasons.append("full name match")
        for u in usernames_l:
            if u in tf:
                reasons.append(f"username ({u})")
        for em in emails_l:
            if em in tf:
                reasons.append(f"email ({em})")
        for dom in domains_l:
            if dom in tf:
                reasons.append(f"domain ({dom})")
        for ct in ctx_tokens:
            if ct in tf:
                reasons.append(f"context ({ct})")
        return reasons

    for u, data in (results.get("usernames") or {}).items():
        for prof in data.get("rich_profiles") or []:
            blob = " ".join([
                prof.get("display_name", ""), prof.get("bio", ""), prof.get("company", ""),
                prof.get("location", ""), prof.get("blog", ""), prof.get("twitter", ""),
                prof.get("public_email", ""), " ".join(prof.get("extra") or []),
            ])
            if prof.get("display_name"):
                discovered_clues["names"].add(prof["display_name"])
            if prof.get("location"):
                discovered_clues["locations"].add(prof["location"])
            if prof.get("twitter"):
                discovered_clues["usernames"].add(prof["twitter"])
            if prof.get("public_email"):
                discovered_clues["emails"].add(prof["public_email"])
            if prof.get("blog"):
                discovered_clues["domains"].add(prof["blog"])

            reasons = match_score(blob + " " + u)
            entry = f"**{prof['platform']}** (`{u}`): {prof.get('display_name') or '-'} — {prof['url']}"
            if len(set(reasons)) >= 2 or (prof["platform"] == "Keybase" and prof.get("extra")):
                high.append(f"{entry} *({', '.join(dict.fromkeys(reasons))})*")
            else:
                medium.append(f"{entry}" + (f" *({', '.join(dict.fromkeys(reasons))})*" if reasons else ""))

        for h in data.get("wmn_hits") or []:
            blob = f"{h.get('title', '')} {h.get('description', '')} {h.get('url', '')}"
            entry = f"**{h['site']}** (`{u}`, {h.get('category', '')}): {h['url']}" + (f" — _{html.unescape(h['title'])}_" if h.get("title") else "")
            if name_tokens and all(t in _fold(blob) for t in name_tokens):
                high.append(f"{entry} *(full name matched in page title/description)*")
            elif len(u) >= 6:
                medium.append(entry)
            else:
                low.append(f"{entry} *(short username — possible namesake or collision)*")

    for em_data in results.get("emails") or []:
        em = em_data["email"]
        g = em_data.get("gravatar")
        if g:
            if g.get("display_name") and not g["display_name"].startswith("("):
                discovered_clues["names"].add(g["display_name"])
            if g.get("username"):
                discovered_clues["usernames"].add(g["username"])
            if g.get("location"):
                discovered_clues["locations"].add(g["location"])
            reasons = match_score(f"{g.get('display_name', '')} {g.get('username', '')} {g.get('bio', '')} {em}")
            entry = f"**Gravatar** (`{em}`): {g.get('display_name') or '-'} — {g['url']}"
            (high if len(set(reasons)) >= 2 else medium).append(entry)
        for p in em_data.get("pgp") or []:
            high.append(f"**OpenPGP** (`{em}`, {p['server']}): {p['info']} — {p['url']}")
        for gh in em_data.get("github_users") or []:
            high.append(f"**GitHub email match** (`{em}`): `{gh['login']}` — {gh['url']}")
        for wm in (em_data.get("web_mentions") or [])[:5]:
            medium.append(f"**Public web email mention** (`{em}`): {wm['title']} — {wm['link']}")

    for ph in results.get("phones") or []:
        for cm in (ph.get("cross_mentions") or [])[:5]:
            high.append(f"**Phone + clue cross-web record** (`{ph['e164']}`): {cm['title']} — {cm['link']}")
        for wm in (ph.get("web_mentions") or [])[:5]:
            medium.append(f"**Public web phone mention** (`{ph['e164']}`): {wm['title']} — {wm['link']}")

    fn = results.get("full_name") or {}
    for w in fn.get("wikipedia") or []:
        medium.append(f"**Wikipedia ({w['lang']})**: {w['title']} — {w['url']}")
    for c in (fn.get("cross_queries") or [])[:8]:
        high.append(f"**Cross-query match**: {c['title']} — {c['link']}")
    for p in (fn.get("profiles_web") or [])[:10]:
        blob = f"{p.get('title', '')} {p.get('snippet', '')} {p.get('link', '')}"
        reasons = match_score(blob)
        entry = f"**Public profile**: {p['title']} — {p['link']}"
        if len(set(reasons)) >= 2:
            high.append(f"{entry} *({', '.join(dict.fromkeys(reasons))})*")
        else:
            low.append(f"{entry} *(same name may belong to a different individual)*")

    def dedup(lst):
        seen, res = set(), []
        for x in lst:
            if x not in seen:
                seen.add(x)
                res.append(x)
        return res

    return {
        "high": dedup(high)[:40],
        "medium": dedup(medium)[:60],
        "low": dedup(low)[:40],
        "discovered": {k: sorted(v)[:15] for k, v in discovered_clues.items() if v},
    }


def _render_report(job: dict, inputs: dict, results: dict, corr: dict, elapsed: float) -> str:
    """Render the complete structured English Markdown OSINT investigation report."""
    now_dt = datetime.now(TZ)
    tz_label = now_dt.tzname() or os.getenv("SIGIL_TIMEZONE", "UTC")
    now_str = f"{now_dt.strftime('%Y-%m-%d %H:%M:%S')} ({tz_label})"
    extra_context = (inputs.get("context") or inputs.get("extra_context") or "").strip()
    lines = [
        f"# OSINT Investigation Report — {job['label']}",
        "",
        f"- **Job ID:** `{job['id']}`",
        f"- **Date:** {now_str}",
        f"- **Elapsed:** {elapsed:.1f} s",
        f"- **Depth:** `{inputs.get('depth', 'detailed')}`",
        "",
        (
            "> **Open-Source & Passive Research Disclaimer:** This report was compiled exclusively from "
            "lawful, publicly accessible open-source intelligence (OSINT) sources using passive lookups. "
            "No breach databases, private subscriber lookups, active intrusion techniques, or paid data "
            "brokers were used. Because usernames and full names can belong to multiple distinct "
            "individuals, no single finding establishes identity on its own; every finding should be "
            "independently verified through its source link."
        ),
        "",
        "## 1. Provided Clues",
    ]
    for lbl, val in (
        ("Username", ", ".join(inputs.get("usernames") or [])),
        ("Full name", inputs.get("full_name") or ""),
        ("Email", ", ".join(inputs.get("emails") or [])),
        ("Phone", ", ".join(inputs.get("phones") or [])),
        ("Domain", ", ".join(inputs.get("domains") or [])),
        ("IP address", ", ".join(inputs.get("ips") or [])),
        ("File", inputs.get("file_path") or ""),
        ("Additional context", extra_context),
    ):
        if val:
            lines.append(f"- **{lbl}:** `{val}`")

    lines += ["", "## 2. Cross-Correlation and Highlighted Findings"]
    if corr["discovered"]:
        lines.append("### Discovered Secondary Clues (from Public Profiles)")
        clue_labels = {
            "names": "Names",
            "usernames": "Usernames",
            "domains": "Domains",
            "locations": "Locations",
            "emails": "Emails",
        }
        for k, vals in corr["discovered"].items():
            lines.append(f"- **{clue_labels.get(k, k)}:** " + ", ".join(vals))
        lines.append("")

    lines.append(f"### High-Confidence / Cross-Verified Findings ({len(corr['high'])})")
    lines.extend([f"- {x}" for x in corr["high"]] or ["- No directly cross-verified findings."])
    lines.append("")
    lines.append(f"### Medium-Confidence Findings ({len(corr['medium'])})")
    lines.extend([f"- {x}" for x in corr["medium"][:35]] or ["- No medium-confidence findings."])
    if len(corr["medium"]) > 35:
        lines.append(f"- *(All {len(corr['medium'])} medium-confidence findings are detailed in the section tables below.)*")
    lines.append("")
    lines.append(f"### Low-Confidence / Possible Namesake or Collision ({len(corr['low'])})")
    lines.extend([f"- {x}" for x in corr["low"][:25]] or ["- No low-confidence findings."])

    if results.get("usernames"):
        lines += ["", "## 3. Username Findings"]
        for u, udata in results["usernames"].items():
            note = " *(derived from email local-part)*" if udata.get("derived") else ""
            lines += ["", f"### Username: `{u}`{note}"]
            if udata.get("rich_profiles"):
                lines.append("#### Rich Public API Profiles")
                for p in udata["rich_profiles"]:
                    lines.append(f"- **{p['platform']}** — {p['url']}")
                    details = []
                    for fk, fl in (
                        ("display_name", "Name"),
                        ("bio", "Bio"),
                        ("company", "Company"),
                        ("location", "Location"),
                        ("blog", "Website"),
                        ("twitter", "Twitter/X"),
                        ("public_email", "Public email"),
                        ("created_at", "Joined"),
                        ("stats", "Summary"),
                    ):
                        if p.get(fk):
                            details.append(f"{fl}: {p[fk]}")
                    if details:
                        lines.append("  - " + " | ".join(details))
                    for ex in p.get("extra") or []:
                        lines.append(f"  - {ex}")
            wmn = udata.get("wmn_hits") or []
            lines.append(
                f"#### Platform Scan (WhatsMyName — {udata.get('wmn_checked', 0)} sites checked, "
                f"{len(wmn)} matches, {udata.get('wmn_errors', 0)} timeouts/errors)"
            )
            if wmn:
                lines.append("| Platform | Category | Page Title / Summary | Source URL |")
                lines.append("|---|---|---|---|")
                for h in sorted(wmn, key=lambda x: (x.get("category", ""), x.get("site", ""))):
                    t = html.unescape(h.get("title") or h.get("description") or "-").replace("|", "/").replace("\n", " ")[:90]
                    lines.append(f"| {h['site']} | {h.get('category', '-')} | {t} | {h['url']} |")
            else:
                lines.append("- No verified platform matches found.")
            if udata.get("web_mentions"):
                lines.append("#### Public Web Mentions for Username")
                for wm in udata["web_mentions"][:10]:
                    lines.append(f"- **{wm['title']}** — {wm['link']}")
                    if wm.get("snippet"):
                        lines.append(f"  - {wm['snippet']}")

    if results.get("emails"):
        lines += ["", "## 4. Email Findings"]
        for em in results["emails"]:
            lines += ["", f"### Email: `{em['email']}`"]
            if not em["valid_syntax"]:
                lines.append("- Invalid email format.")
                continue
            lines.append(
                f"- **Domain:** `{em['domain']}` | **Provider:** {em['provider'] or 'Unknown'} | "
                f"**Free service:** {'Yes' if em['is_free_provider'] else 'No (custom/corporate domain)'} | "
                f"**Disposable:** {'Yes' if em['is_disposable'] else 'No'}"
            )
            if em["mx"]:
                lines.append("- **MX records:** `" + "`, `".join(em["mx"][:5]) + "`")
            if em["spf"]:
                lines.append(f"- **SPF:** `{em['spf']}`")
            if em["dmarc"]:
                lines.append(f"- **DMARC:** `{em['dmarc']}`")
            g = em.get("gravatar")
            if g:
                lines.append(
                    f"- **Gravatar:** {g['url']} | Name: {g.get('display_name') or '-'} | "
                    f"Username: {g.get('username') or '-'} | Location: {g.get('location') or '-'}"
                )
                if g.get("bio"):
                    lines.append(f"  - Bio: {g['bio']}")
                if g.get("accounts"):
                    lines.append("  - Linked accounts: " + "; ".join(g["accounts"]))
                if g.get("urls"):
                    lines.append("  - Links: " + ", ".join(g["urls"]))
            else:
                lines.append("- **Gravatar:** No record found.")
            if em["pgp"]:
                for p in em["pgp"]:
                    lines.append(f"- **OpenPGP ({p['server']}):** {p['info']} — {p['url']}")
            else:
                lines.append("- **OpenPGP:** No records found on public keyservers.")
            if em["github_users"]:
                lines.append("- **GitHub public email match:** " + ", ".join(f"`{u['login']}` ({u['url']})" for u in em["github_users"]))
            if em["web_mentions"]:
                lines.append("#### Public Web Mentions for Email")
                for wm in em["web_mentions"]:
                    lines.append(f"- **{wm['title']}** — {wm['link']}")
                    if wm.get("snippet"):
                        lines.append(f"  - {wm['snippet']}")

    if results.get("phones"):
        lines += ["", "## 5. Phone Number Findings"]
        for ph in results["phones"]:
            lines += ["", f"### Phone: `{ph['input']}`"]
            if ph.get("error"):
                lines.append(f"- Error: {ph['error']}")
                continue
            lines.append(f"- **E.164:** `{ph['e164']}` | **International:** `{ph['international']}` | **National:** `{ph['national']}`")
            lines.append(
                f"- **Valid number:** {'Yes' if ph['valid'] else 'No'} | **Line type:** {ph['type']} | "
                f"**Country/Region:** {ph['region'] or ph['country_code']}"
            )
            if ph["original_carrier"]:
                lines.append(
                    f"- **Original carrier block:** {ph['original_carrier']} "
                    "*(Note: current carrier may differ due to number portability.)*"
                )
            if ph["timezones"]:
                lines.append("- **Timezones:** " + ", ".join(ph["timezones"]))
            if ph["cross_mentions"]:
                lines.append("#### Public Web Records Matching Additional Clues")
                for wm in ph["cross_mentions"]:
                    lines.append(f"- **{wm['title']}** — {wm['link']}")
                    if wm.get("snippet"):
                        lines.append(f"  - {wm['snippet']}")
            if ph["web_mentions"]:
                lines.append("#### Public Web Mentions")
                for wm in ph["web_mentions"]:
                    lines.append(f"- **{wm['title']}** — {wm['link']}")
                    if wm.get("snippet"):
                        lines.append(f"  - {wm['snippet']}")
            else:
                lines.append("- No direct matches found on publicly indexed web pages.")

    fn = results.get("full_name") or {}
    if fn.get("name"):
        lines += ["", f"## 6. Full Name and Public Web Findings (`{fn['name']}`)"]
        if fn.get("wikipedia"):
            lines.append("### Wikipedia")
            for w in fn["wikipedia"]:
                lines.append(f"- **{w['title']} ({w['lang']})** — {w['url']} — {w['snippet']}")
        if fn.get("wikidata"):
            lines.append("### Wikidata")
            for w in fn["wikidata"]:
                lines.append(f"- **{w['label']} (`{w['id']}`)** — {w['description']} — {w['url']}")
        for sec_key, sec_title in (
            ("cross_queries", "Cross-Combination Queries"),
            ("profiles_web", "Public Social and Professional Profiles"),
            ("academic_docs", "Academic Publications and Public Documents (PDF/ORCID/Scholar)"),
            ("news", "News and Press Mentions"),
            ("general_web", "General Public Web Results"),
        ):
            items = fn.get(sec_key) or []
            if items:
                lines.append(f"### {sec_title} ({len(items)})")
                for it in items:
                    meta = f" ({it['source']}, {it['date']})" if (it.get("source") or it.get("date")) else ""
                    lines.append(f"- **{it['title']}**{meta} — {it['link']}")
                    if it.get("snippet"):
                        lines.append(f"  - {it['snippet']}")

    if results.get("domains"):
        lines += ["", "## 7. Domain, WHOIS, and Web Infrastructure Findings"]
        for d in results["domains"]:
            lines += ["", f"### Domain: `{d['domain']}`"]
            if d.get("rdap"):
                rd = d["rdap"]
                ev = rd.get("events") or {}
                lines.append(
                    f"- **RDAP Registrar:** {rd.get('registrar') or '-'} | "
                    f"**Registered:** {ev.get('registration', '-')} | "
                    f"**Expires:** {ev.get('expiration', '-')} | "
                    f"**Updated:** {ev.get('last changed', '-')}"
                )
                if rd.get("nameservers"):
                    lines.append("- **RDAP Nameservers:** `" + "`, `".join(rd["nameservers"]) + "`")
            wh = d.get("whois") or {}
            if wh and not wh.get("error"):
                srvs = ", ".join(wh.get("servers") or [])
                lines.append(f"#### WHOIS Record (`{srvs}`)")
                lines.append(
                    f"- **Registrar:** {wh.get('registrar') or '-'} | "
                    f"**Created:** {wh.get('created') or '-'} | "
                    f"**Expires:** {wh.get('expires') or '-'} | "
                    f"**Updated:** {wh.get('updated') or '-'}"
                )
                extra_w = []
                if wh.get("registrant_org"):
                    extra_w.append(f"**Registrant/Org:** {wh['registrant_org']}")
                if wh.get("registrant_country"):
                    extra_w.append(f"**Country:** {wh['registrant_country']}")
                if wh.get("dnssec"):
                    extra_w.append(f"**DNSSEC:** {wh['dnssec']}")
                if wh.get("abuse_email"):
                    extra_w.append(f"**Abuse:** `{wh['abuse_email']}`")
                if extra_w:
                    lines.append("- " + " | ".join(extra_w))
                if wh.get("statuses"):
                    lines.append("- **Status:** `" + "`, `".join(wh["statuses"]) + "`")
                if wh.get("nameservers"):
                    lines.append("- **WHOIS Nameservers:** `" + "`, `".join(wh["nameservers"]) + "`")
                if wh.get("raw_excerpt"):
                    lines.append("```text\n" + wh["raw_excerpt"] + "\n```")
            elif wh.get("error"):
                lines.append(f"- **WHOIS error:** {wh['error']}")
            if d.get("dns"):
                lines.append("#### DNS Records")
                for qt, vals in d["dns"].items():
                    lines.append(f"- **{qt}:** " + " | ".join(f"`{v[:140]}`" for v in vals[:8]))
            if d.get("tls"):
                t = d["tls"]
                lines.append(
                    f"- **TLS Certificate:** Issuer: {t.get('issuer', '-')} | "
                    f"Validity: {t.get('not_before', '-')} → {t.get('not_after', '-')}"
                )
                if t.get("sans"):
                    lines.append("  - SANs: `" + "`, `".join(t["sans"][:15]) + "`")
            if d.get("crt_subdomains"):
                lines.append(
                    f"- **crt.sh Subdomains ({len(d['crt_subdomains'])} unique / {d['crt_count']} certificates):** `"
                    + "`, `".join(d["crt_subdomains"][:35])
                    + "`"
                )
            web = d.get("web") or {}
            hp = web.get("homepage") or {}
            if hp and not hp.get("error"):
                lines.append(f"- **Web Homepage:** HTTP {hp.get('status')} → {hp.get('final_url')} | Title: _{hp.get('title') or '-'}_")
                if hp.get("headers"):
                    lines.append("  - Headers: " + ", ".join(f"`{k}: {v}`" for k, v in hp["headers"].items()))
                if web.get("social_links"):
                    lines.append("  - Social links on page: " + ", ".join(web["social_links"][:10]))
                if web.get("emails_on_page"):
                    lines.append("  - Public emails on page: `" + "`, `".join(web["emails_on_page"][:10]) + "`")
                if web.get("security_txt"):
                    lines.append("  - `security.txt` present.")
                if web.get("sitemap"):
                    lines.append("  - `sitemap.xml` present.")
            if d.get("wayback"):
                wb = d["wayback"]
                lines.append(f"- **Wayback Machine:** {wb['first']} → {wb['last']} ({wb['samples']}+ snapshots) — {wb['url']}")
            if d.get("urlscan"):
                lines.append(
                    "- **URLScan.io history:** "
                    + "; ".join(f"{u['time']} {u['ip']} ({u['asnname']}) {u['report']}" for u in d["urlscan"][:5])
                )

    if results.get("ips"):
        lines += ["", "## 8. IP Address Findings"]
        for ipd in results["ips"]:
            lines += ["", f"### IP: `{ipd['ip']}`"]
            geo = ipd.get("geo") or {}
            if geo:
                lines.append(
                    f"- **Location & ISP:** {geo.get('city', '-')}, {geo.get('regionName', '-')}, {geo.get('country', '-')} | "
                    f"ISP: {geo.get('isp', '-')} | Org: {geo.get('org', '-')} | AS: {geo.get('as', '-')} | "
                    f"Hosting: {geo.get('hosting')} | Proxy: {geo.get('proxy')}"
                )
            if ipd.get("rdap"):
                rd = ipd["rdap"]
                lines.append(f"- **RDAP:** {rd.get('name', '-')} ({rd.get('cidr', '-')}) | Country: {rd.get('country', '-')}")
            if ipd.get("ripestat"):
                rs = ipd["ripestat"]
                lines.append(f"- **RIPEstat:** ASN {rs.get('asns')} | Prefix: `{rs.get('prefix')}`")
            if ipd.get("ptr"):
                lines.append("- **Reverse DNS (PTR):** `" + "`, `".join(ipd["ptr"]) + "`")
            idb = ipd.get("internetdb") or {}
            if idb:
                lines.append(
                    f"- **Shodan InternetDB:** Ports: `{idb.get('ports') or []}` | "
                    f"Hostnames: `{idb.get('hostnames') or []}` | CPEs: `{idb.get('cpes') or []}` | "
                    f"CVEs: `{idb.get('vulns') or []}` | Tags: `{idb.get('tags') or []}`"
                )
            if ipd.get("threat_flags"):
                lines.append("- **Public Reputation Flags:** " + "; ".join(ipd["threat_flags"]))
            else:
                lines.append("- **Public Reputation Lists:** Not listed on Tor exit node or Feodo blocklists.")

    if results.get("file_meta"):
        fm = results["file_meta"]
        lines += ["", f"## 9. File Metadata Analysis (`{fm.get('file', '')}`)"]
        if fm.get("error"):
            lines.append(f"- Error: {fm['error']}")
        else:
            lines.append(f"- **Type:** `{fm.get('type')}` | **Size:** {fm.get('size_bytes')} bytes")
            for k, v in (fm.get("metadata") or {}).items():
                lines.append(f"- **{k}:** `{v}`")
            if fm.get("gps"):
                g = fm["gps"]
                lines.append(f"- **GPS Location:** `{g['lat']}, {g['lon']}` — {g['maps']}")

    lines.append("")
    return "\n".join(lines)


def run_investigation(job: dict, serper_api_key: str = "", host_file_path: str = "") -> dict:
    """Execute the full multi-stage passive OSINT investigation synchronously inside the worker thread.

    Updates job progress fields in-place, honors job['cancel'] at every stage, and writes the
    completed Markdown report atomically to REPORTS_ROOT (mounted read-only inside the sandbox).
    """
    started = time.time()
    inputs = job["inputs"]
    depth = inputs.get("depth", "detailed")

    def check_cancel():
        if job.get("cancel"):
            raise OsintCancelled("Investigation cancelled by user request")

    def set_progress(pct: int, stage: str):
        job["progress"] = max(0, min(100, int(pct)))
        job["stage"] = stage

    results = {"usernames": {}, "emails": [], "phones": [], "full_name": {}, "domains": [], "ips": [], "file_meta": None}

    usernames = list(inputs.get("usernames") or [])
    emails = list(inputs.get("emails") or [])
    phones = list(inputs.get("phones") or [])
    full_name = (inputs.get("full_name") or "").strip()
    domains = list(inputs.get("domains") or [])
    ips = list(inputs.get("ips") or [])
    extra_context = (inputs.get("context") or inputs.get("extra_context") or "").strip()

    derived_handles = []
    for em in emails:
        if "@" in em:
            lp, dom = em.lower().split("@", 1)
            if dom not in FREE_MAIL_DOMAINS and dom not in DISPOSABLE_DOMAINS:
                ok_d, clean_d = is_valid_public_domain(dom)
                if ok_d and clean_d not in domains:
                    domains.append(clean_d)
            if not usernames and re.match(r"^[a-z0-9._-]{4,30}$", lp):
                derived_handles.append(lp)

    all_u = [(u, False) for u in usernames] + [(u, True) for u in derived_handles[:1]]
    if all_u:
        wmn_sites = _load_wmn_sites(depth)
        for idx, (u, is_derived) in enumerate(all_u):
            check_cancel()
            base_pct = 5 + int((idx / max(1, len(all_u))) * 40)
            set_progress(base_pct, f"Querying public username APIs ({u})")
            rich = _rich_username_apis(u, check_cancel)
            check_cancel()
            wmn_hits, wmn_checked, wmn_errors = [], 0, 0
            sites_for_u = _load_wmn_sites("fast") if is_derived else wmn_sites
            if sites_for_u:
                set_progress(base_pct + 4, f"Starting WhatsMyName scan ({u}: 0/{len(sites_for_u)} sites)")

                def on_prog(p, _u=u, _bp=base_pct, _span=int(36 / max(1, len(all_u)))):
                    frac = p.get("done", 0) / max(1, p.get("total", 1))
                    set_progress(
                        _bp + 4 + int(frac * _span),
                        f"WhatsMyName ({_u}): {p.get('done')}/{p.get('total')} sites, {p.get('found')} matches",
                    )

                try:
                    wres = _run_sandbox_helper(
                        {"mode": "wmn", "username": u, "sites": sites_for_u, "concurrency": 35, "timeout": 8},
                        job,
                        on_progress=on_prog,
                        timeout=180,
                    )
                    wmn_hits = wres.get("hits") or []
                    wmn_checked = int(wres.get("checked") or 0)
                    wmn_errors = int(wres.get("errors") or 0)
                except OsintCancelled:
                    raise
                except Exception as e:
                    job.setdefault("notes", []).append(f"WhatsMyName ({u}) partial error: {str(e)[:120]}")
            web_mentions = (
                _serper_search(f'"{u}"' + (f" {extra_context}" if extra_context else ""), serper_api_key, num=8)
                if (serper_api_key and not is_derived)
                else []
            )
            results["usernames"][u] = {
                "derived": is_derived,
                "rich_profiles": rich,
                "wmn_hits": wmn_hits,
                "wmn_checked": wmn_checked,
                "wmn_errors": wmn_errors,
                "web_mentions": web_mentions,
            }

    if emails:
        set_progress(50, f"Inspecting email sources ({len(emails)} address{'es' if len(emails) != 1 else ''})")
        for em in emails:
            check_cancel()
            results["emails"].append(_investigate_email(em, serper_api_key, check_cancel))

    if phones:
        set_progress(60, f"Analyzing phone metadata and public web mentions ({len(phones)} number{'s' if len(phones) != 1 else ''})")
        extra_clues = ([full_name] if full_name else []) + domains[:1]
        for ph in phones:
            check_cancel()
            results["phones"].append(_investigate_phone(ph, serper_api_key, extra_clues, check_cancel))

    if full_name:
        set_progress(70, f"Running full-name and cross-web search ({full_name})")
        results["full_name"] = _investigate_full_name(full_name, extra_context, usernames, emails, domains, serper_api_key, check_cancel)

    if domains:
        set_progress(80, f"Analyzing domains, DNS, crt.sh, and Wayback ({len(domains)} domain{'s' if len(domains) != 1 else ''})")
        for dom in domains[:3]:
            check_cancel()
            results["domains"].append(_investigate_domain(dom, job, check_cancel))

    if ips:
        set_progress(88, f"Analyzing public IPs, Shodan InternetDB, and ASN data ({len(ips)} IP{'s' if len(ips) != 1 else ''})")
        for ip_s in ips[:3]:
            check_cancel()
            results["ips"].append(_investigate_ip(ip_s, check_cancel))

    if host_file_path:
        check_cancel()
        set_progress(92, "Extracting file metadata and EXIF data")
        results["file_meta"] = _investigate_file(host_file_path, inputs.get("file_path", ""), job)

    check_cancel()
    set_progress(95, "Cross-correlating findings and writing report")
    corr = _cross_correlate(inputs, results)
    elapsed = time.time() - started
    report_md = _render_report(job, inputs, results, corr, elapsed)

    os.makedirs(REPORTS_ROOT, exist_ok=True)
    ts = datetime.now(TZ).strftime("%Y-%m-%d_%H%M%S")
    fname = f"{ts}_{_slug(job['label'])}_{job['id']}.md"
    host_report = os.path.join(REPORTS_ROOT, fname)
    tmp_report = host_report + ".tmp"
    with open(tmp_report, "w", encoding="utf-8") as f:
        f.write(report_md)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(tmp_report, 0o644)
    except OSError:
        pass
    os.replace(tmp_report, host_report)

    total_wmn_hits = sum(len(v.get("wmn_hits") or []) for v in results["usernames"].values())
    total_rich = sum(len(v.get("rich_profiles") or []) for v in results["usernames"].values())
    set_progress(100, "Completed")
    return {
        "host_report": host_report,
        "container_report": f"{CONTAINER_REPORT_DIR}/{fname}",
        "filename": fname,
        "elapsed": round(elapsed, 1),
        "stats": {
            "high_confidence": len(corr["high"]),
            "medium_confidence": len(corr["medium"]),
            "low_confidence": len(corr["low"]),
            "rich_profiles": total_rich,
            "platform_matches": total_wmn_hits,
            "report_bytes": len(report_md.encode("utf-8")),
        },
        "top_high": corr["high"][:8],
    }
