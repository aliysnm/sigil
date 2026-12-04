from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

BANNED_TERMS = (
    "7903315816",
    "192.168.1.110",
    "gen-lang-client-0542521386",
    "asus-server",
    "synthenis",
    "altarya",
    "aionix",
    "win2016",
    "sancaktepe",
    "araz",
    "b8:fb:b3:64:52:25",
    "wlp4s0",
    "sigil_agentbot",
    "gemini-2.",
    "gemini-2.5",
    "gemini-2.0",
    "namaz_vakitleri",
    "sifre_bul",
    "kart_gir",
    "eposta_motoru",
    "proton vpn",
    "sigil-vpn",
    "/home/ali",
    "ali ömer",
)

SECRET_REGEXES = (
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


def _python_targets() -> list[Path]:
    targets = list(REPO_ROOT.rglob("*.py"))
    for helper in ("sigil-usb", "sigil-host-access"):
        p = REPO_ROOT / "host_helpers" / helper
        if p.exists():
            targets.append(p)
    return sorted(set(targets))


def test_license_and_notice_present() -> None:
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    notice_text = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    assert "Sigil" in notice_text
    assert "Apache License 2.0" in notice_text
    assert "https://github.com/aliysnm/sigil" in notice_text


def test_all_python_files_parse_cleanly() -> None:
    targets = _python_targets()
    assert len(targets) >= 15
    for path in targets:
        source = path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(path))


def test_zero_inline_comments_in_python_code() -> None:
    violations: list[str] = []
    for path in _python_targets():
        source = path.read_text(encoding="utf-8")
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                if tok.start[0] == 1 and tok.string.startswith("#!"):
                    continue
                violations.append(f"{path.relative_to(REPO_ROOT)}:{tok.start[0]} {tok.string}")
    assert violations == [], f"Inline comments found: {violations[:10]}"


def test_zero_personal_data_secrets_or_gemini2_anywhere_in_repo() -> None:
    findings: list[str] = []
    skip_dirs = {".git", "__pycache__", ".pytest_cache", "data", "secrets", "workspace"}
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in skip_dirs or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.name == "test_privacy_and_hygiene.py":
            continue
        if path.suffix in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pyc", ".f32"}:
            continue
        raw = path.read_text(encoding="utf-8", errors="ignore")
        low = raw.lower()
        for term in BANNED_TERMS:
            if term in low:
                findings.append(f"{path.relative_to(REPO_ROOT)} matched '{term}'")
        for pat in SECRET_REGEXES:
            if pat.search(raw):
                findings.append(f"{path.relative_to(REPO_ROOT)} matched secret pattern")
        if path.name not in {"NOTICE", "README.md", "pyproject.toml", "CONTRIBUTING.md"} and "aliysnm" in low:
            findings.append(f"{path.relative_to(REPO_ROOT)} matched handle outside package metadata")
    assert findings == [], f"Privacy/hygiene violations: {findings[:20]}"
