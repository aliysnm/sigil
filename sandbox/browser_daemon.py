#!/usr/bin/env python3
"""Persistent headless Chrome and X11 automation daemon exposing a JSON-RPC HTTP interface."""

import base64
import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from selenium import webdriver
from selenium.common.exceptions import NoAlertPresentException, NoSuchWindowException, TimeoutException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

os.environ.setdefault("TZ", "UTC")
if hasattr(time, "tzset"):
    time.tzset()

WORKSPACE_DIR = os.getenv("SIGIL_WORKSPACE", "/workspace")
PROFILE_DIR = os.getenv("CHROME_PROFILE_DIR", os.path.join(WORKSPACE_DIR, ".chromium-profile"))
DOWNLOADS_DIR = os.getenv("CHROME_DOWNLOADS_DIR", os.path.join(WORKSPACE_DIR, "Downloads"))
SCREENSHOTS_DIR = os.getenv("BROWSER_SCREENSHOTS_DIR", os.path.join(WORKSPACE_DIR, "temp", "screenshots"))
DISPLAY_NUM = os.getenv("DISPLAY", ":99")
DEBUG_PORT = int(os.getenv("CHROME_DEBUG_PORT", "9222"))
DAEMON_BIND = os.getenv("BROWSER_DAEMON_BIND", "0.0.0.0")
DAEMON_PORT = int(os.getenv("BROWSER_DAEMON_PORT", "8765"))
COMMAND_TIMEOUT_SECONDS = int(os.getenv("BROWSER_COMMAND_TIMEOUT", "600"))
CHROME_BIN = os.getenv("CHROME_BIN", "/usr/bin/google-chrome-stable")
CHROMEDRIVER_BIN = os.getenv("CHROMEDRIVER_BIN", "/usr/bin/chromedriver")
SCREEN_WIDTH = int(os.getenv("SCREEN_WIDTH", "1920"))
SCREEN_HEIGHT = int(os.getenv("SCREEN_HEIGHT", "1080"))

driver = None
element_map = {}
known_handles = set()
_rpc_lock = threading.Lock()

PROTECTED_EXTENSIONS = {
    "edibdbjcniadpccecjdfdjjppcpchdlm": "I still don't care about cookies",
    "ddkjiahejlhfcafbddmgiahcphecmpfh": "uBlock Origin Lite",
    "bhchdcejhohfmigjafbampogmaanbfkg": "User-Agent Switcher and Manager",
}

for _extra_ext in os.getenv("BROWSER_PROTECTED_EXTENSIONS", "").split(","):
    _clean_ext = _extra_ext.strip()
    if len(_clean_ext) == 32:
        PROTECTED_EXTENSIONS.setdefault(_clean_ext, _clean_ext)

PROTECTED_CHROME_PREFIXES = tuple(
    p.strip().lower()
    for p in os.getenv("BROWSER_PROTECTED_URLS", "").split(",")
    if p.strip()
)

STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
window.chrome = window.chrome || { runtime: {} };
"""

DEEP_SNAPSHOT_JS = """
return (() => {
  window.__sigil_els = {};
  const textChunks = [];
  const quietBlocks = [];
  const seen = new Set();
  const NAV_ROLES = new Set(['navigation', 'menubar', 'toolbar', 'tablist']);
  const interactive = [];
  let idx = 1;

  const isVisible = (el) => {
    if (!el || !el.getBoundingClientRect) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 2 && r.height > 2 && r.bottom > 0 && r.right > 0;
  };

  const INTERACTIVE_TAGS = new Set([
    'a', 'button', 'input', 'textarea', 'select', 'summary', 'option',
    'cr-button', 'cr-icon-button', 'cr-toggle', 'cr-checkbox', 'cr-input',
    'cr-search-field', 'cr-link-row', 'cr-radio-button', 'cr-expand-button',
    'cr-tabs', 'extensions-toggle-row'
  ]);

  const INTERACTIVE_ROLES = new Set([
    'button', 'link', 'checkbox', 'switch', 'tab', 'menuitem', 'option', 'radio', 'searchbox', 'textbox', 'combobox'
  ]);

  const getLabel = (el) => {
    const hidden = el.type === 'password';
    const parts = [
      el.innerText,
      hidden ? '' : el.value,
      el.getAttribute && el.getAttribute('label'),
      el.getAttribute && el.getAttribute('aria-label'),
      el.getAttribute && el.getAttribute('placeholder'),
      el.getAttribute && el.getAttribute('title'),
      el.getAttribute && el.getAttribute('name'),
      el.id
    ];
    for (const p of parts) {
      if (p && typeof p === 'string' && p.trim()) {
        return p.trim().replace(/\\s+/g, ' ').slice(0, 90);
      }
    }
    return '';
  };

  const isField = (el, tag, role) => tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable || role === 'textbox' || role === 'searchbox' || role === 'combobox';

  const clean = (t) => (t || '').trim().replace(/\\s+/g, ' ').slice(0, 90);

  const fieldName = (el) => {
    const owner = el.getRootNode();
    const named = (el.getAttribute('aria-labelledby') || '').split(/\\s+/).filter(Boolean)
      .map((id) => (owner.getElementById ? owner.getElementById(id) : null)).filter(Boolean).map((n) => n.innerText).join(' ');
    const own = el.getAttribute('aria-label') || named || (el.labels && el.labels[0] && el.labels[0].innerText)
      || el.getAttribute('placeholder') || el.getAttribute('label') || el.getAttribute('title');
    if (own && own.trim()) return clean(own);
    let node = el;
    for (let i = 0; i < 6 && node; i++) {
      node = node.parentElement || (node.getRootNode() && node.getRootNode().host);
      if (!node || !node.getAttribute) break;
      const near = node.getAttribute('label') || node.getAttribute('aria-label');
      if (near && near.trim()) return clean(near);
      const tagged = node.querySelector && node.querySelector('label, [id="label"], .label');
      if (tagged && tagged.innerText && tagged.innerText.trim()) return clean(tagged.innerText);
    }
    return clean(el.getAttribute('name') || el.id);
  };

  const fieldValue = (el) => {
    if (el.type === 'password') return '';
    const value = el.isContentEditable ? el.innerText : el.value;
    return typeof value === 'string' ? value.trim().replace(/\\s+/g, ' ').slice(0, 60) : '';
  };

  const walk = (root, quiet) => {
    if (!root) return;
    const children = root.children || root.childNodes || [];
    for (let i = 0; i < children.length; i++) {
      const node = children[i];
      if (!node) continue;
      if (node.nodeType === Node.TEXT_NODE) {
        const t = (node.textContent || '').trim();
        if (t && !quiet && node.parentElement && isVisible(node.parentElement)) {
          textChunks.push(t);
        }
        continue;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) continue;
      const tag = (node.tagName || '').toLowerCase();
      if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'svg' || tag === 'path') continue;

      const role = (node.getAttribute('role') || '').toLowerCase();
      const isFooter = tag === 'footer' || role === 'contentinfo';
      const isNav = tag === 'nav' || NAV_ROLES.has(role);
      if (!quiet && (isFooter || isNav)) quietBlocks.push({node, isNav});
      if (isVisible(node)) {
        const isInter = INTERACTIVE_TAGS.has(tag) || INTERACTIVE_ROLES.has(role) || node.isContentEditable || node.onclick != null;
        if (isInter && idx <= 100) {
          const field = isField(node, tag, role);
          const label = field ? fieldName(node) : getLabel(node);
          const href = node.getAttribute('href') || node.href || '';
          const type = node.getAttribute('type') || '';
          const checked = node.checked !== undefined ? node.checked : (node.getAttribute('aria-checked') || node.getAttribute('checked'));
          const key = `${tag}|${label}|${href}`;
          const repeated = label && href && seen.has(key);
          seen.add(key);
          if (!repeated && (label || href || tag.includes('input') || tag.includes('toggle') || tag.includes('checkbox') || tag === 'textarea' || tag === 'select')) {
            window.__sigil_els[String(idx)] = node;
            const r = node.getBoundingClientRect();
            const cx = Math.round(r.left + r.width / 2);
            const cy = Math.round(r.top + r.height / 2);
            let desc = `[${idx}] <${tag}`;
            if (type) desc += ` type='${type}'`;
            if (checked !== null && checked !== undefined && checked !== '') desc += ` checked=${checked}`;
            desc += `> ${label}`;
            if (field) {
              const value = fieldValue(node);
              desc += value ? ` [filled: ${value}]` : ' [empty]';
            }
            if (href && typeof href === 'string' && !href.startsWith('javascript:')) desc += ` -> ${href.replace(location.origin, '').slice(0, 80)}`;
            desc += ` (x=${cx},y=${cy})`;
            interactive.push(desc);
            idx++;
          }
        }
      }

      if (node.shadowRoot) {
        walk(node.shadowRoot, quiet || isFooter || isNav);
      }
      walk(node, quiet || isFooter || isNav);
    }
  };

  walk(document.documentElement, false);
  const wholeText = (document.body && document.body.innerText) ? document.body.innerText.trim() : '';
  let fullText = wholeText;
  for (const block of quietBlocks) {
    if (block.isNav && idx > 100) continue;
    const t = (block.node.innerText || '').trim();
    if (t.length > 20) fullText = fullText.replace(t, '');
  }
  fullText = fullText.replace(/[ \\t]+\\n/g, '\\n').replace(/\\n{2,}/g, '\\n').trim();
  if (fullText.length < 200) fullText = wholeText;
  const shadowText = textChunks.join('\\n').replace(/\\n{3,}/g, '\\n\\n').trim();
  if (shadowText.length > fullText.length) {
    fullText = shadowText;
  }
  return {
    text: fullText.length <= 6000 ? fullText : `${fullText.slice(0, 3000)}\\n[... ${fullText.length - 5900} characters omitted ...]\\n${fullText.slice(-2900)}`,
    interactive: interactive
  };
})();
"""

DEEP_FIND_AND_CLICK_JS = """
const target = arguments[0];
const cleanIdx = target.replace(/^[\\[\\s]+|[\\]\\s]+$/g, '');
let el = (window.__sigil_els && window.__sigil_els[cleanIdx]) ? window.__sigil_els[cleanIdx] : null;

const findDeep = (root, pred) => {
  if (!root) return null;
  const children = root.children || [];
  for (let i = 0; i < children.length; i++) {
    const node = children[i];
    if (pred(node)) return node;
    if (node.shadowRoot) {
      const found = findDeep(node.shadowRoot, pred);
      if (found) return found;
    }
    const foundChild = findDeep(node, pred);
    if (foundChild) return foundChild;
  }
  return null;
};

if (!el) {
  try { el = document.querySelector(target); } catch(e) {}
}
if (!el) {
  const low = target.toLowerCase();
  el = findDeep(document.documentElement, (n) => {
    const txt = (n.innerText || n.value || n.getAttribute?.('aria-label') || n.getAttribute?.('label') || n.title || '').trim().toLowerCase();
    return txt === low;
  }) || findDeep(document.documentElement, (n) => {
    const txt = (n.innerText || n.value || n.getAttribute?.('aria-label') || n.getAttribute?.('label') || '').trim().toLowerCase();
    return txt && txt.includes(low) && n.children.length <= 3;
  });
}
if (!el) return {ok: false, error: 'Element not found: ' + target};
el.scrollIntoView({block: 'center', inline: 'center'});
el.focus?.();
const r = el.getBoundingClientRect();
const x = r.left + r.width / 2, y = r.top + r.height / 2;
let top = document.elementFromPoint(x, y);
while (top && top.shadowRoot) {
  const inner = top.shadowRoot.elementFromPoint(x, y);
  if (!inner || inner === top) break;
  top = inner;
}
if (r.width > 0 && r.height > 0 && top && (top === el || el.contains(top) || top.contains(el))) {
  return {ok: true, tag: el.tagName, x, y};
}
el.click();
return {ok: true, tag: el.tagName};
"""

DEEP_FIND_AND_TYPE_JS = """
const target = arguments[0];
const text = arguments[1];
const pressEnter = arguments[2];
const cleanIdx = target.replace(/^[\\[\\s]+|[\\]\\s]+$/g, '');
let el = (window.__sigil_els && window.__sigil_els[cleanIdx]) ? window.__sigil_els[cleanIdx] : null;

const findDeep = (root, pred) => {
  if (!root) return null;
  const children = root.children || [];
  for (let i = 0; i < children.length; i++) {
    const node = children[i];
    if (pred(node)) return node;
    if (node.shadowRoot) {
      const found = findDeep(node.shadowRoot, pred);
      if (found) return found;
    }
    const foundChild = findDeep(node, pred);
    if (foundChild) return foundChild;
  }
  return null;
};

if (!el) {
  try { el = document.querySelector(target); } catch(e) {}
}
if (!el) {
  el = findDeep(document.documentElement, (n) => {
    try { return n.matches && n.matches(target); } catch(e) { return false; }
  });
}
if (!el) return {ok: false, error: 'Input element not found: ' + target};

if (el.shadowRoot) {
  const inner = findDeep(el.shadowRoot, (n) => n.tagName === 'INPUT' || n.tagName === 'TEXTAREA');
  if (inner) el = inner;
}

el.scrollIntoView({block: 'center', inline: 'center'});
el.focus();
if ('value' in el) {
  const nativeSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set
    || Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')?.set;
  if (nativeSetter) {
    nativeSetter.call(el, text);
  } else {
    el.value = text;
  }
} else if (el.isContentEditable) {
  el.innerText = text;
}
el.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true, data: text}));
el.dispatchEvent(new Event('change', {bubbles: true, composed: true}));
if (pressEnter) {
  el.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, composed: true}));
  el.dispatchEvent(new KeyboardEvent('keyup', {key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, composed: true}));
  if (el.form) {
    try { el.form.requestSubmit ? el.form.requestSubmit() : el.form.submit(); } catch(e) {}
  }
}
return {ok: true, tag: el.tagName};
"""

UNINSTALL_JS = """window.__sigilRemoved = null;
chrome.management.uninstall(%s, {showConfirmDialog: true},
    () => { window.__sigilRemoved = chrome.runtime.lastError ? chrome.runtime.lastError.message : "ok"; });
1"""

LIST_EXTENSIONS_JS = """
const done = arguments[arguments.length - 1];
chrome.management.getAll(done);
"""


def _normalize_url(url: str) -> str:
    u = (url or "").strip()
    if not u:
        return "about:blank"
    low = u.lower()
    valid_prefixes = (
        "http://",
        "https://",
        "chrome://",
        "chrome-extension://",
        "about:",
        "file://",
        "data:",
        "javascript:",
        "view-source:",
        "devtools://",
    )
    if low.startswith(valid_prefixes) or "://" in u:
        return u
    return "https://" + u


def _is_protected_url(url: str) -> bool:
    if not url:
        return False
    if any(f"://{ext_id}" in url or (url.startswith("chrome://") and ext_id in url) for ext_id in PROTECTED_EXTENSIONS):
        return True
    low = url.lower()
    return any(low.startswith(prefix) for prefix in PROTECTED_CHROME_PREFIXES)


def ensure_x11():
    """Ensure the virtual X11 display server and window manager are running."""
    os.environ["DISPLAY"] = DISPLAY_NUM
    disp_num = DISPLAY_NUM.lstrip(":")
    res = subprocess.run(["pgrep", "-f", f"Xvfb {DISPLAY_NUM}"], capture_output=True)
    if res.returncode != 0:
        for stale in (f"/tmp/.X{disp_num}-lock", f"/tmp/.X11-unix/X{disp_num}"):
            try:
                if os.path.lexists(stale):
                    os.remove(stale)
            except Exception:
                pass
        subprocess.Popen(
            [
                "Xvfb",
                DISPLAY_NUM,
                "-screen",
                "0",
                f"{SCREEN_WIDTH}x{SCREEN_HEIGHT}x24",
                "-ac",
                "+extension",
                "GLX",
                "+render",
                "-noreset",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.8)

    if shutil.which("openbox"):
        res_wm = subprocess.run(["pgrep", "-x", "openbox"], capture_output=True)
        if res_wm.returncode != 0:
            env = os.environ.copy()
            env["DISPLAY"] = DISPLAY_NUM
            subprocess.Popen(["openbox"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.4)


def _is_debug_port_open() -> bool:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{DEBUG_PORT}/json/version", timeout=1.5).read()
        return True
    except Exception:
        return False


def ensure_chromium_process():
    """Start Chrome with a persistent profile and CDP debugging port if not already running."""
    ensure_x11()
    os.makedirs(PROFILE_DIR, exist_ok=True)
    os.makedirs(DOWNLOADS_DIR, exist_ok=True)
    os.makedirs(SCREENSHOTS_DIR, exist_ok=True)
    if _is_debug_port_open():
        return

    subprocess.run(["pkill", "-9", "-f", "chrome"], capture_output=True)
    time.sleep(0.3)
    for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
        lp = os.path.join(PROFILE_DIR, lock_name)
        if os.path.lexists(lp):
            try:
                os.remove(lp)
            except Exception:
                pass

    default_dir = os.path.join(PROFILE_DIR, "Default")
    os.makedirs(default_dir, exist_ok=True)
    prefs_path = os.path.join(default_dir, "Preferences")
    prefs_data = {}
    if os.path.exists(prefs_path):
        try:
            with open(prefs_path, "r", encoding="utf-8") as f:
                prefs_data = json.load(f)
        except Exception:
            prefs_data = {}

    prof = prefs_data.setdefault("profile", {})
    prof["exit_type"] = "Normal"
    prof["exited_cleanly"] = True
    prof["password_manager_enabled"] = True
    prof["cookie_controls_mode"] = 0
    prof["block_third_party_cookies"] = False
    prof.setdefault("default_content_setting_values", {})["cookies"] = 1

    prefs_data["credentials_enable_service"] = True
    prefs_data.setdefault("signin", {})["allowed"] = True
    prefs_data["signin"]["allowed_on_next_startup"] = True
    prefs_data.setdefault("session", {})["restore_on_startup"] = 1

    dl = prefs_data.setdefault("download", {})
    dl["default_directory"] = DOWNLOADS_DIR
    dl["prompt_for_download"] = False
    dl["directory_upgrade"] = True

    try:
        with open(prefs_path, "w", encoding="utf-8") as f:
            json.dump(prefs_data, f)
    except Exception:
        pass

    local_state_path = os.path.join(PROFILE_DIR, "Local State")
    if os.path.exists(local_state_path):
        try:
            with open(local_state_path, "r", encoding="utf-8") as f:
                ls_data = json.load(f)
            ls_data.setdefault("user_experience_metrics", {}).setdefault("stability", {})["exited_cleanly"] = True
            with open(local_state_path, "w", encoding="utf-8") as f:
                json.dump(ls_data, f)
        except Exception:
            pass

    env = os.environ.copy()
    env["DISPLAY"] = DISPLAY_NUM
    cmd = [
        CHROME_BIN,
        f"--remote-debugging-port={DEBUG_PORT}",
        "--remote-debugging-address=127.0.0.1",
        f"--user-data-dir={PROFILE_DIR}",
        "--password-store=basic",
        "--disable-blink-features=AutomationControlled",
        "--disable-features=BlockThirdPartyCookies,CookieDeprecationFacilitatedTesting,ThirdPartyStoragePartitioning",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--start-maximized",
        "--window-position=0,0",
        f"--window-size={SCREEN_WIDTH},{SCREEN_HEIGHT}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-infobars",
        "--hide-crash-restore-bubble",
        "--disable-session-crashed-bubble",
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--ignore-gpu-blocklist",
        "--enable-webgl",
    ]
    subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(30):
        if _is_debug_port_open():
            break
        time.sleep(0.3)


def _apply_stealth(d):
    try:
        d.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": STEALTH_JS})
    except Exception:
        pass


def reset_driver():
    """Discard the active Selenium handle and terminate leftover chromedriver processes."""
    global driver
    driver = None
    subprocess.run(["pkill", "-f", "chromedriver"], capture_output=True)


def get_driver():
    """Return a connected Selenium WebDriver attached to the persistent Chrome instance."""
    global driver
    ensure_chromium_process()
    if driver is not None:
        try:
            _ = driver.current_window_handle
            return driver
        except NoSuchWindowException:
            try:
                driver.switch_to.window(driver.window_handles[-1])
                return driver
            except Exception:
                driver = None
        except Exception:
            driver = None

    opts = Options()
    opts.binary_location = CHROME_BIN
    opts.page_load_strategy = "eager"
    opts.unhandled_prompt_behavior = "ignore"
    opts.add_experimental_option("debuggerAddress", f"127.0.0.1:{DEBUG_PORT}")
    try:
        driver = webdriver.Chrome(options=opts)
    except Exception:
        service = Service(CHROMEDRIVER_BIN)
        driver = webdriver.Chrome(service=service, options=opts)
    driver.set_page_load_timeout(300)
    driver.command_executor.client_config.timeout = COMMAND_TIMEOUT_SECONDS
    _apply_stealth(driver)
    return driver


def _list_targets() -> list:
    return json.loads(
        urllib.request.urlopen(f"http://127.0.0.1:{DEBUG_PORT}/json/list", timeout=3).read().decode("utf-8")
    )


def get_tabs_info(d):
    """Return indexed metadata for all open Chrome tabs."""
    handles = list(d.window_handles)
    try:
        cur = d.current_window_handle
    except Exception:
        cur = handles[0] if handles else None
    try:
        targets = {t["id"]: t for t in _list_targets()}
    except Exception:
        targets = {}

    tabs = []
    for idx, h in enumerate(handles):
        target_id = h.replace("CDwindow-", "")
        target = targets.get(target_id) or {}
        tab = {
            "index": idx,
            "title": (target.get("title") or "New Tab").strip(),
            "url": target.get("url") or "about:blank",
            "active": (h == cur),
        }
        try:
            tab["chrome_window"] = d.execute_cdp_cmd("Browser.getWindowForTarget", {"targetId": target_id}).get(
                "windowId"
            )
        except Exception:
            pass
        tabs.append(tab)
    return tabs


def _trusted_click(d, x: float, y: float):
    """Dispatch a real CDP mouse event so pages treat it as a trusted user gesture."""
    button = {"button": "left", "clickCount": 1}
    d.execute_cdp_cmd("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
    d.execute_cdp_cmd("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "buttons": 1, **button})
    d.execute_cdp_cmd("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, **button})


def _bring_to_front(d):
    try:
        d.execute_cdp_cmd("Page.bringToFront", {})
    except Exception:
        pass


def _open_dialog(d):
    try:
        return d.switch_to.alert.text
    except NoAlertPresentException:
        return None
    except Exception:
        return None


def _follow_new_window(d) -> str:
    """Switch focus automatically when an action opens a popup or new tab."""
    global known_handles
    handles = list(d.window_handles)
    new = [h for h in handles if h not in known_handles]
    first_run = not known_handles
    known_handles = set(handles)
    if first_run or not new:
        return ""
    try:
        if d.current_window_handle == new[-1]:
            return ""
    except Exception:
        pass
    target_id = new[-1].replace("CDwindow-", "")
    for _ in range(15):
        try:
            if any(t["id"] == target_id and t.get("url") for t in _list_targets()):
                break
        except Exception:
            pass
        time.sleep(0.2)
    else:
        return ""
    d.switch_to.window(new[-1])
    _apply_stealth(d)
    _bring_to_front(d)
    for _ in range(25):
        if d.execute_script("return document.readyState") != "loading":
            break
        time.sleep(0.2)
    return new[-1]


def _close_protected_targets() -> list:
    """Close any open browser pages targeting protected extensions or restricted chrome:// URLs."""
    closed = []
    try:
        for target in _list_targets():
            url = target.get("url", "")
            if target.get("type") == "page" and _is_protected_url(url):
                urllib.request.urlopen(f"http://127.0.0.1:{DEBUG_PORT}/json/close/{target['id']}", timeout=3).read()
                closed.append(url)
    except Exception:
        pass
    return closed


def _scrot(out_path: str, region: str = "") -> bool:
    env = os.environ.copy()
    env["DISPLAY"] = DISPLAY_NUM
    cmd = ["scrot", "-o"] + (["-a", region] if region else []) + [out_path]
    try:
        res = subprocess.run(cmd, env=env, capture_output=True)
        return res.returncode == 0 and os.path.exists(out_path)
    except FileNotFoundError:
        return False


def capture_desktop(region: str = "") -> dict:
    """Capture the full X11 screen, including browser chrome, overlays, and native dialogs."""
    ensure_x11()
    os.makedirs(SCREENSHOTS_DIR, exist_ok=True)
    out_path = os.path.join(
        SCREENSHOTS_DIR,
        f"desktop_{time.strftime('%Y%m%d_%H%M%S')}_{time.time_ns() % 1000000}.png",
    )
    if not _scrot(out_path, region):
        return {"ok": False, "error": "Failed to capture desktop screenshot."}
    return {"ok": True, "filename": os.path.basename(out_path), "container_path": out_path, "region": region}


def capture_screenshot(
    d,
    full_page: bool = False,
    tab_index: int = -1,
    show_tabs_bar: bool = True,
    filename: str = "",
    region: str = "",
) -> dict:
    """Capture either a full-page CDP screenshot, an X11 desktop frame, or a viewport screenshot."""
    ensure_x11()
    os.makedirs(SCREENSHOTS_DIR, exist_ok=True)
    handles = list(d.window_handles)
    if 0 <= tab_index < len(handles):
        d.switch_to.window(handles[tab_index])
        _bring_to_front(d)
        time.sleep(0.5)

    dialog = _open_dialog(d)
    if dialog is not None:
        full_page = False
        show_tabs_bar = True
        cur_url = ""
        cur_title = ""
    else:
        cur_url = d.current_url
        cur_title = d.title

    if not filename:
        ts = time.strftime("%Y%m%d_%H%M%S")
        suffix = "full" if full_page else "window"
        filename = f"chrome_{suffix}_{ts}_{time.time_ns() % 1000000}.png"
    if not filename.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
        filename += ".png"

    out_path = os.path.join(SCREENSHOTS_DIR, os.path.basename(filename))

    if full_page:
        try:
            metrics = d.execute_cdp_cmd("Page.getLayoutMetrics", {})
            content_size = metrics.get("contentSize") or metrics.get("cssContentSize") or {}
            width = max(1280, min(int(content_size.get("width", SCREEN_WIDTH)), 2560))
            height = max(900, min(int(content_size.get("height", SCREEN_HEIGHT)), 12000))
            d.execute_cdp_cmd(
                "Emulation.setDeviceMetricsOverride",
                {
                    "mobile": False,
                    "width": width,
                    "height": height,
                    "deviceScaleFactor": 1,
                },
            )
            time.sleep(0.4)
            shot = d.execute_cdp_cmd(
                "Page.captureScreenshot",
                {
                    "format": "png",
                    "fromSurface": True,
                    "captureBeyondViewport": True,
                },
            )
            d.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})
            with open(out_path, "wb") as f:
                f.write(base64.b64decode(shot["data"]))
        except Exception:
            d.save_screenshot(out_path)
    elif show_tabs_bar:
        if not _scrot(out_path, region) and dialog is None:
            d.save_screenshot(out_path)
    else:
        d.save_screenshot(out_path)

    return {
        "ok": True,
        "filename": os.path.basename(out_path),
        "container_path": out_path,
        "url": cur_url,
        "title": cur_title,
        "full_page": full_page,
        "real_chrome_gui": (not full_page and show_tabs_bar),
        "js_dialog": dialog,
        "tabs": get_tabs_info(d),
    }


def snapshot_page(d, read_page: bool = True):
    """Extract text content, indexed Shadow DOM interactive elements, and tab state for the active page."""
    global element_map
    element_map = {}
    time.sleep(0.3)
    followed = _follow_new_window(d)
    dialog = _open_dialog(d)
    if dialog is not None:
        return {
            "ok": True,
            "js_dialog": dialog,
            "note": "A browser dialog is open on the page. Respond using action='page' with subaction='alert_accept' or subaction='alert_dismiss'.",
            "tabs": get_tabs_info(d),
        }
    title = d.title
    url = d.current_url
    if not read_page:
        return {
            "ok": True,
            "url": url,
            "title": title,
            "new_window_followed": bool(followed),
            "tabs": get_tabs_info(d),
        }

    try:
        deep = d.execute_script(DEEP_SNAPSHOT_JS) or {}
        body_text = deep.get("text", "")
        interactive = deep.get("interactive", [])
    except Exception:
        try:
            body_text = d.find_element(By.TAG_NAME, "body").text
        except Exception:
            body_text = ""
        interactive = []

    return {
        "ok": True,
        "url": url,
        "title": title,
        "text": body_text[:6000],
        "interactive_elements": interactive[:100],
        "new_window_followed": bool(followed),
        "tabs": get_tabs_info(d),
    }


def _x11(*args) -> str:
    env = os.environ.copy()
    env["DISPLAY"] = DISPLAY_NUM
    try:
        return subprocess.run(list(args), env=env, capture_output=True, text=True, timeout=10).stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def _display_size() -> tuple[int, int]:
    raw = _x11("xdotool", "getdisplaygeometry").strip().split()
    if len(raw) == 2 and raw[0].isdigit() and raw[1].isdigit():
        return int(raw[0]), int(raw[1])
    return SCREEN_WIDTH, SCREEN_HEIGHT


def handle_desktop_input(data: dict) -> dict:
    """Dispatch mouse or keyboard input directly to the X11 desktop via xdotool."""
    ensure_x11()
    sub = (data.get("subaction") or "click").lower()
    x_int = int(data.get("x", 0))
    y_int = int(data.get("y", 0))
    x2_int = int(data.get("x2", 0))
    y2_int = int(data.get("y2", 0))
    x, y, x2, y2 = str(x_int), str(y_int), str(x2_int), str(y2_int)
    text = str(data.get("text") or "")
    width, height = _display_size()
    if sub not in ("key", "type") and not (
        0 <= x_int < width and 0 <= y_int < height and 0 <= x2_int < width and 0 <= y2_int < height
    ):
        return {"ok": False, "error": f"Coordinates ({x},{y}) are out of bounds for {width}x{height} screen."}

    if sub in ("click", "left_click"):
        _x11("xdotool", "mousemove", x, y, "sleep", "0.05", "click", "1")
    elif sub == "double_click":
        _x11("xdotool", "mousemove", x, y, "sleep", "0.05", "click", "--repeat", "2", "1")
    elif sub == "triple_click":
        _x11("xdotool", "mousemove", x, y, "sleep", "0.05", "click", "--repeat", "3", "1")
    elif sub == "right_click":
        _x11("xdotool", "mousemove", x, y, "sleep", "0.05", "click", "3")
    elif sub == "move":
        _x11("xdotool", "mousemove", x, y)
    elif sub == "drag":
        _x11(
            "xdotool",
            "mousemove",
            x,
            y,
            "sleep",
            "0.05",
            "mousedown",
            "1",
            "sleep",
            "0.1",
            "mousemove",
            x2,
            y2,
            "sleep",
            "0.1",
            "mouseup",
            "1",
        )
    elif sub in ("scroll_up", "scroll_down"):
        _x11(
            "xdotool",
            "mousemove",
            x,
            y,
            "sleep",
            "0.05",
            "click",
            "--repeat",
            text or "3",
            "4" if sub == "scroll_up" else "5",
        )
    elif sub == "key":
        _x11("xdotool", "key", *text.split())
    elif sub == "type":
        _x11("xdotool", "type", "--delay", "35", text)
    else:
        return {"ok": False, "error": f"Unknown desktop subaction: {sub}"}
    time.sleep(0.2)
    return {"ok": True, "subaction": sub, "x": x_int, "y": y_int}


def list_x11_windows() -> list:
    """List every top-level X11 window on screen, including native dialogs Selenium cannot inspect."""
    active = _x11("xdotool", "getactivewindow").strip()
    windows = []
    if shutil.which("xprop"):
        for wid in re.findall(r"0x[0-9a-f]+", _x11("xprop", "-root", "_NET_CLIENT_LIST")):
            window_id = str(int(wid, 16))
            props = _x11("xprop", "-id", wid, "_NET_WM_NAME", "WM_CLASS", "_NET_WM_WINDOW_TYPE")
            title = re.search(r'_NET_WM_NAME\(UTF8_STRING\) = "(.*)"', props)
            kind = re.search(r"_NET_WM_WINDOW_TYPE_(\w+)", props)
            cls = (
                re.findall(r'"([^"]*)"', props.split("WM_CLASS", 1)[-1].splitlines()[0])
                if "WM_CLASS" in props
                else []
            )
            geo = dict(
                re.findall(r"(X|Y|WIDTH|HEIGHT)=(-?\d+)", _x11("xdotool", "getwindowgeometry", "--shell", window_id))
            )
            windows.append(
                {
                    "window_id": int(window_id),
                    "title": title.group(1) if title else "",
                    "app": cls[-1] if cls else "",
                    "type": (kind.group(1).lower() if kind else "normal"),
                    "active": window_id == active,
                    "x": int(geo.get("X", 0)),
                    "y": int(geo.get("Y", 0)),
                    "width": int(geo.get("WIDTH", 0)),
                    "height": int(geo.get("HEIGHT", 0)),
                }
            )

    if not windows and shutil.which("wmctrl"):
        for line in _x11("wmctrl", "-l", "-G", "-x").splitlines():
            parts = line.split(None, 8)
            if len(parts) < 8 or not parts[0].startswith("0x"):
                continue
            try:
                window_id = str(int(parts[0], 16))
                wx, wy, ww, wh = int(parts[2]), int(parts[3]), int(parts[4]), int(parts[5])
            except ValueError:
                continue
            wm_class = parts[6]
            app_name = wm_class.split(".")[-1] if wm_class and wm_class != "N/A" else ""
            title_text = parts[8].strip() if len(parts) > 8 else ""
            windows.append(
                {
                    "window_id": int(window_id),
                    "title": title_text,
                    "app": app_name,
                    "type": "normal",
                    "active": window_id == active,
                    "x": wx,
                    "y": wy,
                    "width": ww,
                    "height": wh,
                }
            )

    if not windows and shutil.which("xdotool"):
        for wid_str in _x11("xdotool", "search", "--onlyvisible", "--name", "").splitlines():
            wid_str = wid_str.strip()
            if not wid_str.isdigit():
                continue
            title_text = _x11("xdotool", "getwindowname", wid_str).strip()
            geo = dict(
                re.findall(r"(X|Y|WIDTH|HEIGHT)=(-?\d+)", _x11("xdotool", "getwindowgeometry", "--shell", wid_str))
            )
            windows.append(
                {
                    "window_id": int(wid_str),
                    "title": title_text,
                    "app": "",
                    "type": "normal",
                    "active": wid_str == active,
                    "x": int(geo.get("X", 0)),
                    "y": int(geo.get("Y", 0)),
                    "width": int(geo.get("WIDTH", 0)),
                    "height": int(geo.get("HEIGHT", 0)),
                }
            )
    return windows


def handle_windows(d, data: dict) -> dict:
    """List, focus, close, minimize, maximize, or reposition X11 windows."""
    ensure_x11()
    sub = (data.get("subaction") or "list").lower()
    raw_wid = data.get("window_id", 0)
    wid_int = int(str(raw_wid), 0) if str(raw_wid).strip() else 0
    wid = str(wid_int)
    hex_wid = hex(wid_int)
    if sub != "list":
        current_windows = list_x11_windows()
        if wid not in {str(w["window_id"]) for w in current_windows}:
            return {"ok": False, "error": f"Window not found: {wid}", "windows": current_windows}
        if sub == "focus":
            if shutil.which("wmctrl"):
                _x11("wmctrl", "-i", "-a", hex_wid)
            _x11("xdotool", "windowactivate", "--sync", wid)
        elif sub == "close":
            if shutil.which("xdotool"):
                _x11("xdotool", "windowactivate", "--sync", wid, "key", "--clearmodifiers", "alt+F4")
            elif shutil.which("wmctrl"):
                _x11("wmctrl", "-i", "-c", hex_wid)
        elif sub == "minimize":
            _x11("xdotool", "windowminimize", wid)
        elif sub == "maximize":
            if shutil.which("wmctrl"):
                _x11("wmctrl", "-i", "-r", hex_wid, "-b", "add,maximized_vert,maximized_horz")
            _x11("xdotool", "windowmove", wid, "0", "0", "windowsize", wid, "100%", "100%")
        elif sub == "move_resize":
            _x11("xdotool", "windowmove", wid, str(int(data.get("x", 0))), str(int(data.get("y", 0))))
            _x11(
                "xdotool",
                "windowsize",
                wid,
                str(int(data.get("width", 1280))),
                str(int(data.get("height", 800))),
            )
        else:
            return {"ok": False, "error": f"Unknown window subaction: {sub}"}
        time.sleep(0.6)
    return {"ok": True, "windows": list_x11_windows(), "tabs": get_tabs_info(d)}


def _extension_name(manifest_path: str, manifest: dict) -> str:
    name = manifest.get("name", "")
    key = re.fullmatch(r"__MSG_(.+)__", name)
    if not key:
        return name
    root = os.path.dirname(manifest_path)
    for locale in (manifest.get("default_locale"), "en", "en_US"):
        try:
            with open(os.path.join(root, "_locales", str(locale), "messages.json"), encoding="utf-8") as f:
                messages = {k.lower(): v for k, v in json.load(f).items()}
            return messages[key.group(1).lower()]["message"]
        except Exception:
            continue
    return name


def list_extensions() -> list:
    """Inspect installed Chrome extensions from the persistent browser profile."""
    try:
        with open(os.path.join(PROFILE_DIR, "Default", "Preferences"), encoding="utf-8") as f:
            settings = json.load(f).get("extensions", {}).get("settings", {})
    except Exception:
        settings = {}
    extensions = {}
    for path in sorted(glob.glob(os.path.join(PROFILE_DIR, "Default", "Extensions", "*", "*", "manifest.json"))):
        ext_id = path.split(os.sep)[-3]
        if len(ext_id) != 32:
            continue
        try:
            with open(path, encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception:
            continue
        action = manifest.get("action") or manifest.get("browser_action") or {}
        extensions[ext_id] = {
            "id": ext_id,
            "name": _extension_name(path, manifest),
            "version": manifest.get("version"),
            "enabled": not (settings.get(ext_id) or {}).get("disable_reasons"),
            "protected": ext_id in PROTECTED_EXTENSIONS,
            "popup": action.get("default_popup"),
            "options": manifest.get("options_page") or (manifest.get("options_ui") or {}).get("page"),
        }
    return list(extensions.values())


def handle_extensions(d, data: dict) -> dict:
    """List installed Chrome extensions, open popup or options pages, or remove unprotected extensions."""
    sub = (data.get("subaction") or "list").lower()
    extensions = list_extensions()
    if sub == "list":
        return {
            "ok": True,
            "extensions": extensions,
            "note": "Extensions with protected=true cannot be opened, modified, or removed. For toolbar extensions, use desktop_input.",
        }
    ext = next((e for e in extensions if e["id"] == data.get("extension_id")), None)
    if ext is None:
        return {"ok": False, "error": "Extension not found.", "extensions": extensions}
    if ext.get("protected"):
        return {"ok": False, "error": "This extension is protected and cannot be opened, used, or modified."}
    if sub == "remove":
        d.switch_to.new_window("tab")
        d.get("chrome://extensions")
        _bring_to_front(d)
        settings_tab = d.current_window_handle
        before = set(d.window_handles)
        d.execute_cdp_cmd(
            "Runtime.evaluate",
            {"expression": UNINSTALL_JS % json.dumps(ext["id"]), "userGesture": True},
        )
        time.sleep(1)
        _x11("xdotool", "key", "Return")
        result = None
        for _ in range(16):
            result = d.execute_script("return window.__sigilRemoved")
            if result:
                break
            time.sleep(0.25)
        if not result:
            _x11("xdotool", "key", "Escape")
            result = "Chrome confirmation dialog did not respond"
        left = [e["name"] for e in d.execute_async_script(LIST_EXTENSIONS_JS)]
        for handle in d.window_handles:
            if handle not in before:
                d.switch_to.window(handle)
                d.close()
        d.switch_to.window(settings_tab)
        d.close()
        d.switch_to.window(d.window_handles[-1])
        _bring_to_front(d)
        global known_handles
        known_handles = set(d.window_handles)
        if result != "ok":
            return {"ok": False, "error": f"Failed to remove {ext['name']}: {result}", "remaining": left}
        return {"ok": True, "removed": ext["name"], "remaining": left}
    page = ext.get(sub)
    if sub not in ("popup", "options") or not page:
        return {
            "ok": False,
            "error": f"This extension has no '{sub}' page; click its toolbar icon instead.",
            "extension": ext,
        }
    d.switch_to.new_window("tab")
    _apply_stealth(d)
    d.get(f"chrome-extension://{ext['id']}/{page.lstrip('/')}")
    _bring_to_front(d)
    return snapshot_page(d)


def get_daemon_status() -> dict:
    """Return daemon health, Chrome CDP status, open tabs, and visible X11 windows."""
    debug_open = _is_debug_port_open()
    tabs = []
    if debug_open:
        if driver is not None:
            try:
                tabs = get_tabs_info(driver)
            except Exception:
                tabs = []
        if not tabs:
            try:
                pages = [t for t in _list_targets() if t.get("type") == "page"]
                tabs = [
                    {
                        "index": idx,
                        "title": (p.get("title") or "New Tab").strip(),
                        "url": p.get("url") or "about:blank",
                        "active": idx == 0,
                    }
                    for idx, p in enumerate(pages)
                ]
            except Exception:
                tabs = []
    return {
        "ok": True,
        "status": "running",
        "debug_port_open": debug_open,
        "display": DISPLAY_NUM,
        "debug_port": DEBUG_PORT,
        "port": DAEMON_PORT,
        "tab_count": len(tabs),
        "tabs": tabs,
        "windows": list_x11_windows(),
    }


class Handler(BaseHTTPRequestHandler):
    """HTTP JSON-RPC handler exposing browser, desktop, window, and extension controls."""

    def _reply(self, res: dict, status_code: int = 200):
        out = json.dumps(res, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        if self.path in ("/", "/health", "/status"):
            if self.path == "/health":
                self._reply(
                    {
                        "ok": True,
                        "status": "running",
                        "debug_port_open": _is_debug_port_open(),
                        "display": DISPLAY_NUM,
                        "port": DAEMON_PORT,
                    }
                )
            else:
                self._reply(get_daemon_status())
            return
        self._reply({"ok": False, "error": f"Not found: {self.path}"}, status_code=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self._reply({"ok": False, "error": f"Invalid JSON payload: {exc}"}, status_code=400)
            return
        if not isinstance(data, dict):
            self._reply({"ok": False, "error": "JSON payload must be an object."}, status_code=400)
            return
        if isinstance(data.get("params"), dict):
            merged = dict(data["params"])
            for k, v in data.items():
                if k != "params":
                    merged[k] = v
            data = merged

        action = (data.get("action") or "").strip().lower()
        if any(ext_id in raw for ext_id in PROTECTED_EXTENSIONS):
            self._reply({"ok": False, "error": "This extension is protected and cannot be opened, used, or modified."})
            return

        with _rpc_lock:
            try:
                if action == "status":
                    res = get_daemon_status()
                else:
                    d = get_driver()
                    if action == "open":
                        url = _normalize_url(data.get("url", ""))
                        if _is_protected_url(url):
                            res = {"ok": False, "error": "This target URL is protected and cannot be opened."}
                        else:
                            if data.get("new_tab"):
                                d.switch_to.new_window("tab")
                                _apply_stealth(d)
                            try:
                                d.get(url)
                            except TimeoutException:
                                try:
                                    d.execute_script("window.stop();")
                                except Exception:
                                    pass
                            res = snapshot_page(d)
                    elif action == "tabs":
                        sub = (data.get("subaction") or "list").lower()
                        t_idx = int(data.get("tab_index", -1))
                        url = (data.get("url") or "").strip()
                        handles = list(d.window_handles)
                        if sub == "new":
                            normalized = _normalize_url(url) if url else ""
                            if normalized and _is_protected_url(normalized):
                                res = {"ok": False, "error": "This target URL is protected and cannot be opened."}
                            else:
                                d.switch_to.new_window("tab")
                                _apply_stealth(d)
                                _bring_to_front(d)
                                if normalized:
                                    try:
                                        d.get(normalized)
                                    except TimeoutException:
                                        try:
                                            d.execute_script("window.stop();")
                                        except Exception:
                                            pass
                                res = snapshot_page(d)
                        elif sub == "switch":
                            if 0 <= t_idx < len(handles):
                                d.switch_to.window(handles[t_idx])
                                _bring_to_front(d)
                                res = snapshot_page(d)
                            else:
                                res = {"ok": False, "error": f"Invalid tab_index {t_idx}", "tabs": get_tabs_info(d)}
                        elif sub == "close":
                            try:
                                cur = d.current_window_handle
                            except Exception:
                                cur = handles[-1] if handles else None
                            if t_idx >= len(handles) or t_idx < -1:
                                res = {"ok": False, "error": f"Invalid tab_index {t_idx}", "tabs": get_tabs_info(d)}
                            elif len(handles) > 1:
                                target = handles[t_idx] if t_idx >= 0 else cur
                                if target not in handles:
                                    target = handles[-1]
                                closed = get_tabs_info(d)[handles.index(target)]["url"]
                                d.switch_to.window(target)
                                d.close()
                                left = list(d.window_handles)
                                d.switch_to.window(cur if cur in left else left[-1])
                                _bring_to_front(d)
                                global known_handles
                                known_handles = set(left)
                                res = (
                                    snapshot_page(d)
                                    if target == cur
                                    else {"ok": True, "closed": closed, "tabs": get_tabs_info(d)}
                                )
                            else:
                                d.get("about:blank")
                                res = snapshot_page(d)
                        else:
                            res = {"ok": True, "tabs": get_tabs_info(d)}
                    elif action == "screenshot":
                        res = capture_screenshot(
                            d,
                            full_page=bool(data.get("full_page", False)),
                            tab_index=int(data.get("tab_index", -1)),
                            show_tabs_bar=bool(data.get("show_tabs_bar", True)),
                            filename=str(data.get("filename") or ""),
                            region=str(data.get("region") or ""),
                        )
                    elif action == "click":
                        target = str(data.get("target") or data.get("selector") or "").strip()
                        js_res = d.execute_script(DEEP_FIND_AND_CLICK_JS, target)
                        if js_res and "x" in js_res:
                            _trusted_click(d, js_res["x"], js_res["y"])
                        if not (js_res and js_res.get("ok")):
                            try:
                                el = d.find_element(By.PARTIAL_LINK_TEXT, target)
                                el.click()
                            except Exception:
                                el = d.find_element(By.CSS_SELECTOR, target)
                                el.click()
                        res = snapshot_page(d)
                    elif action == "type":
                        target = str(data.get("target") or data.get("selector") or "").strip()
                        text = str(data.get("text", ""))
                        press_enter = bool(data.get("press_enter", True))
                        secret = bool(data.get("secret"))
                        hosts = data.get("hosts") or []
                        host = urllib.parse.urlsplit(d.current_url).hostname or ""
                        if hosts and not any(host == h or host.endswith("." + h) for h in hosts):
                            res = {
                                "ok": False,
                                "error": f"Input is restricted to {', '.join(hosts)}, but the open page is {host or d.current_url}. Text was not entered.",
                            }
                        else:
                            typed_ok = False
                            clean_idx = target.strip("[] ")
                            try:
                                el = d.execute_script(
                                    "return window.__sigil_els && window.__sigil_els[arguments[0]];",
                                    clean_idx,
                                )
                                if el is None:
                                    el = d.find_element(By.CSS_SELECTOR, target)
                                if el is not None and (el.tag_name or "").lower() in ("input", "textarea"):
                                    el.click()
                                    cur_val = el.get_attribute("value") or ""
                                    if cur_val:
                                        el.send_keys(Keys.CONTROL + "a")
                                        el.send_keys(Keys.BACKSPACE)
                                    for ch in text:
                                        el.send_keys(ch)
                                        time.sleep(0.03)
                                    if press_enter:
                                        time.sleep(0.1)
                                        el.send_keys(Keys.RETURN)
                                    typed_ok = True
                            except Exception:
                                typed_ok = False

                            if not typed_ok:
                                typed_ok = bool(
                                    (d.execute_script(DEEP_FIND_AND_TYPE_JS, target, text, press_enter) or {}).get("ok")
                                )
                            res = (
                                {"ok": typed_ok, "url": d.current_url, "title": d.title}
                                if secret
                                else snapshot_page(d)
                            )
                    elif action in ("page", "act"):
                        sub = (data.get("subaction") or "snapshot").lower()
                        val = str(data.get("value") or "")
                        amount = int(data.get("amount", 650))
                        js_out = None
                        js_out_present = False
                        valid_sub = True
                        if sub in ("alert_accept", "alert_dismiss"):
                            alert = d.switch_to.alert
                            if val and sub == "alert_accept":
                                alert.send_keys(val)
                            alert.accept() if sub == "alert_accept" else alert.dismiss()
                        elif sub == "scroll_down":
                            d.execute_script(f"window.scrollBy(0, {amount});")
                        elif sub == "scroll_up":
                            d.execute_script(f"window.scrollBy(0, -{amount});")
                        elif sub == "scroll_top":
                            d.execute_script("window.scrollTo(0, 0);")
                        elif sub == "scroll_bottom":
                            d.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                        elif sub == "back":
                            d.back()
                        elif sub == "forward":
                            d.forward()
                        elif sub == "reload":
                            d.refresh()
                        elif sub == "wait":
                            time.sleep(min(15.0, max(0.5, float(val or 2))))
                        elif sub == "press_key":
                            key_map = {
                                "enter": Keys.RETURN,
                                "return": Keys.RETURN,
                                "escape": Keys.ESCAPE,
                                "esc": Keys.ESCAPE,
                                "tab": Keys.TAB,
                                "backspace": Keys.BACKSPACE,
                                "space": Keys.SPACE,
                                "pagedown": Keys.PAGE_DOWN,
                                "pageup": Keys.PAGE_UP,
                                "arrowdown": Keys.ARROW_DOWN,
                                "arrowup": Keys.ARROW_UP,
                            }
                            k = key_map.get(val.lower(), val)
                            d.switch_to.active_element.send_keys(k)
                        elif sub == "eval_js":
                            js_out = d.execute_script(val)
                            js_out_present = True
                        elif sub != "snapshot":
                            valid_sub = False
                            res = {"ok": False, "error": f"Unknown page subaction: {sub}"}
                        if valid_sub:
                            res = snapshot_page(d)
                            if js_out_present:
                                res["js_result"] = js_out
                    elif action in ("desktop_input", "desktop"):
                        desk_res = handle_desktop_input(data)
                        res = snapshot_page(d, read_page=not data.get("look"))
                        res["desktop_action"] = desk_res
                        if data.get("look"):
                            res.update({k: v for k, v in capture_desktop().items() if k != "ok"})
                    elif action in ("desktop_shot", "desktop_screenshot"):
                        res = capture_desktop(region=str(data.get("region") or ""))
                    elif action == "windows":
                        res = handle_windows(d, data)
                    elif action == "extensions":
                        res = handle_extensions(d, data)
                    elif action == "snapshot":
                        res = snapshot_page(d)
                    else:
                        res = {"ok": False, "error": f"Unknown action: {action}"}
            except Exception as e:
                res = {"ok": False, "error": str(e)}
                if "timed out" in str(e).lower() and "page load" not in str(e).lower():
                    reset_driver()
                    res["error"] = (
                        "Chrome did not respond to this command and the driver connection was reset. "
                        "Close any unresponsive window using action='windows' with subaction='close'. "
                        f"Details: {str(e)[:200]}"
                    )
                elif driver is not None:
                    dialog = _open_dialog(driver)
                    if dialog is not None:
                        res["js_dialog"] = dialog

            closed = _close_protected_targets()
            if closed:
                res["protected_closed"] = "Closed protected extension page; protected extensions cannot be accessed."
            self._reply(res)

    def log_message(self, format, *args):
        return


def _ensure_window():
    """Ensure Chrome has at least one visible window when all tabs have been closed."""
    if not any(t.get("type") == "page" for t in _list_targets()):
        req = urllib.request.Request(f"http://127.0.0.1:{DEBUG_PORT}/json/new?chrome://newtab/", method="PUT")
        urllib.request.urlopen(req, timeout=3).read()
        time.sleep(1)
        for window in list_x11_windows():
            _x11(
                "xdotool",
                "windowmove",
                str(window["window_id"]),
                "0",
                "0",
                "windowsize",
                str(window["window_id"]),
                "100%",
                "100%",
            )


def _watchdog_loop():
    """Keep Chrome alive and visible on the virtual display."""
    while True:
        if _rpc_lock.acquire(blocking=False):
            try:
                ensure_chromium_process()
                _ensure_window()
            except Exception:
                pass
            finally:
                _rpc_lock.release()
        time.sleep(8)


def main():
    """Initialize Chrome, launch the watchdog thread, and serve HTTP JSON-RPC requests."""
    subprocess.run(["pkill", "-f", "chromedriver"], capture_output=True)
    ensure_chromium_process()
    watchdog = threading.Thread(target=_watchdog_loop, daemon=True)
    watchdog.start()
    server = HTTPServer((DAEMON_BIND, DAEMON_PORT), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
