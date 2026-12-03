#!/usr/bin/env python3
"""Sandbox-side OSINT network and Office metadata helper.
Reads a single JSON job specification from stdin and emits NDJSON progress and final JSON output on stdout."""
import asyncio
import ipaddress
import json
import os
import posixpath
import re
import signal
import socket
import sys
import urllib.parse

import httpx

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
BLOCKED_SUFFIXES = (".local", ".lan", ".internal", ".home", ".localdomain", ".arpa", ".localhost")


def _is_disallowed_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def _assert_public_domain(domain: str) -> None:
    clean = domain.strip().lower().rstrip(".")
    if not clean or clean == "localhost" or clean.endswith(BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked non-public domain: {clean}")
    infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    for info in infos:
        if _is_disallowed_ip(info[4][0]):
            raise ValueError(f"Domain resolves to non-public IP: {info[4][0]}")


def _extract_meta(html: str) -> tuple[str, str]:
    title = ""
    desc = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:140]
    for pat in (
        r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']{3,300})["\']',
        r'<meta[^>]+content=["\']([^"\']{3,300})["\'][^>]+property=["\']og:description["\']',
        r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']{3,300})["\']',
        r'<meta[^>]+content=["\']([^"\']{3,300})["\'][^>]+name=["\']description["\']',
    ):
        dm = re.search(pat, html, re.I)
        if dm:
            desc = re.sub(r"\s+", " ", dm.group(1)).strip()[:220]
            break
    return title, desc


def _looks_generic_redirect(orig_url: str, final_url: str) -> bool:
    try:
        o = urllib.parse.urlparse(orig_url)
        f = urllib.parse.urlparse(final_url)
        fp = (f.path or "/").rstrip("/").lower()
        op = (o.path or "/").rstrip("/").lower()
        if fp != op and fp in ("", "/login", "/signin", "/sign-in", "/404", "/error", "/not-found", "/accounts/login"):
            return True
    except Exception:
        pass
    return False


async def run_wmn(spec: dict):
    username = (spec.get("username") or "").strip()
    sites = spec.get("sites") or []
    concurrency = max(5, min(50, int(spec.get("concurrency") or 35)))
    timeout_s = max(3.0, min(15.0, float(spec.get("timeout") or 8.0)))
    quoted = urllib.parse.quote(username, safe="")
    total = len(sites)
    sem = asyncio.Semaphore(concurrency)
    hits = []
    done = 0
    errors = 0

    limits = httpx.Limits(max_connections=concurrency + 10, max_keepalive_connections=20)
    timeout = httpx.Timeout(connect=min(5.0, timeout_s), read=timeout_s, write=5.0, pool=5.0)
    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }

    async with httpx.AsyncClient(follow_redirects=True, verify=True, limits=limits, timeout=timeout, headers=headers) as client:
        async def probe(site: dict):
            nonlocal done, errors
            name = site.get("name", "?")
            cat = site.get("cat", "misc")
            uri_check = (site.get("uri_check") or "").replace("{account}", quoted)
            uri_pretty = (site.get("uri_pretty") or uri_check).replace("{account}", quoted)
            e_code = site.get("e_code")
            e_string = site.get("e_string") or ""
            m_code = site.get("m_code")
            m_string = site.get("m_string") or ""
            post_body = site.get("post_body")
            req_headers = dict(site.get("headers") or {})
            if not uri_check.startswith(("http://", "https://")):
                done += 1
                return
            async with sem:
                try:
                    if post_body:
                        body = post_body.replace("{account}", username)
                        resp = await client.post(uri_check, content=body.encode("utf-8"), headers=req_headers)
                    else:
                        resp = await client.get(uri_check, headers=req_headers)
                    text = resp.text[:120_000]
                    code = resp.status_code
                    matched = True
                    if e_code is not None and code != int(e_code):
                        matched = False
                    if matched and e_string and e_string not in text:
                        matched = False
                    if matched and m_string and m_string in text:
                        matched = False
                    if matched and m_code is not None and e_code is not None and int(m_code) != int(e_code) and code == int(m_code):
                        matched = False
                    if matched and not e_string and _looks_generic_redirect(uri_check, str(resp.url)):
                        matched = False
                    if matched:
                        title, desc = _extract_meta(text)
                        hits.append(
                            {
                                "site": name,
                                "category": cat,
                                "url": uri_pretty,
                                "final_url": str(resp.url),
                                "status": code,
                                "title": title,
                                "description": desc,
                            }
                        )
                except Exception:
                    errors += 1
                finally:
                    done += 1
                    if done % 15 == 0 or done == total:
                        print(
                            json.dumps({"type": "progress", "done": done, "total": total, "found": len(hits)}, ensure_ascii=False),
                            flush=True,
                        )

        await asyncio.gather(*(probe(s) for s in sites))

    print(json.dumps({"type": "done", "hits": hits, "checked": done, "errors": errors}, ensure_ascii=False), flush=True)


async def run_domain_web(spec: dict):
    domain = (spec.get("domain") or "").strip().lower()
    out = {
        "domain": domain,
        "homepage": {},
        "robots_txt": "",
        "security_txt": "",
        "sitemap": False,
        "social_links": [],
        "emails_on_page": [],
    }
    try:
        _assert_public_domain(domain)
    except Exception as exc:
        out["homepage"]["error"] = str(exc)
        print(json.dumps(out, ensure_ascii=False), flush=True)
        return

    headers = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
    timeout = httpx.Timeout(connect=6.0, read=10.0, write=5.0, pool=5.0)
    async with httpx.AsyncClient(follow_redirects=True, verify=False, timeout=timeout, headers=headers) as client:
        base = f"https://{domain}"
        resp = None
        for scheme in ("https", "http"):
            try:
                resp = await client.get(f"{scheme}://{domain}")
                base = f"{scheme}://{domain}"
                break
            except Exception as e:
                out["homepage"]["error"] = str(e)[:180]
        if resp is not None:
            html = resp.text[:200_000]
            title, desc = _extract_meta(html)
            keep_hdrs = (
                "server",
                "x-powered-by",
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "via",
                "cf-ray",
                "x-generator",
            )
            hdrs = {k: resp.headers.get(k) for k in keep_hdrs if resp.headers.get(k)}
            out["homepage"] = {
                "status": resp.status_code,
                "final_url": str(resp.url),
                "redirects": [str(r.url) for r in resp.history],
                "title": title,
                "description": desc,
                "headers": hdrs,
            }
            socials = set(
                re.findall(
                    r"https?://(?:www\.)?(?:github\.com|gitlab\.com|linkedin\.com|x\.com|twitter\.com|instagram\.com|youtube\.com|facebook\.com|t\.me|medium\.com)/[A-Za-z0-9_./@-]{2,80}",
                    html,
                    re.I,
                )
            )
            out["social_links"] = sorted(socials)[:20]
            emails = set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html))
            out["emails_on_page"] = sorted(
                e for e in emails if not e.lower().endswith((".png", ".jpg", ".svg", ".webp"))
            )[:15]

        for key, path in (("robots_txt", "/robots.txt"), ("security_txt", "/.well-known/security.txt")):
            try:
                r = await client.get(base + path)
                if r.status_code == 200 and "<html" not in r.text[:200].lower():
                    out[key] = "\n".join(r.text.splitlines()[:25])[:1500]
            except Exception:
                pass
        try:
            r = await client.head(base + "/sitemap.xml")
            out["sitemap"] = r.status_code == 200
        except Exception:
            pass
    print(json.dumps(out, ensure_ascii=False), flush=True)


def run_office_meta(spec: dict):
    raw_path = str(spec.get("path") or "").strip()
    norm = posixpath.normpath(raw_path)
    if norm != "/workspace" and not norm.startswith("/workspace/"):
        print(json.dumps({"error": "File path must reside under /workspace"}, ensure_ascii=False), flush=True)
        return
    ext = os.path.splitext(norm)[1].lower()
    meta = {}
    try:
        if ext == ".docx":
            import docx

            p = docx.Document(norm).core_properties
            for k in ("author", "last_modified_by", "title", "subject", "category", "comments", "created", "modified", "revision"):
                v = getattr(p, k, None)
                if v:
                    meta[k] = str(v)
        elif ext == ".xlsx":
            import openpyxl

            p = openpyxl.load_workbook(norm, read_only=True).properties
            for k in ("creator", "lastModifiedBy", "title", "subject", "category", "description", "created", "modified"):
                v = getattr(p, k, None)
                if v:
                    meta[k] = str(v)
        elif ext == ".pptx":
            import pptx

            p = pptx.Presentation(norm).core_properties
            for k in ("author", "last_modified_by", "title", "subject", "category", "comments", "created", "modified", "revision"):
                v = getattr(p, k, None)
                if v:
                    meta[k] = str(v)
    except Exception as e:
        meta["error"] = str(e)[:200]
    print(json.dumps(meta, ensure_ascii=False), flush=True)


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    raw = sys.stdin.read()
    spec = json.loads(raw)
    mode = spec.get("mode")
    if mode == "wmn":
        asyncio.run(run_wmn(spec))
    elif mode == "domain_web":
        asyncio.run(run_domain_web(spec))
    elif mode == "office_meta":
        run_office_meta(spec)
    else:
        print(json.dumps({"error": f"unknown mode: {mode}"}), flush=True)
        sys.exit(2)


if __name__ == "__main__":
    main()
