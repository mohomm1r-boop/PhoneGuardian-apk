#!/usr/bin/env python3
"""
PhoneGuardian - Termux antivirus / cleaner / organizer / privacy checker
Install : pkg install python termux-api ; pip install flask flask-sock
Run     : python guardian.py            (UI: http://127.0.0.1:5000/?t=TOKEN)
Daemon  : python guardian.py --daemon   (background)  |  --stop
CLI     : python guardian.py --scan storage|privacy|apks|network|apps
Nothing is deleted without confirmation. "Delete" = move to Trash (restorable).
"""
import os, sys, re, json, time, shutil, hashlib, threading, queue, subprocess, socket, select
import zipfile, struct, secrets, ipaddress, ssl, base64, argparse, collections
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from collections import defaultdict, deque

try:
    from flask import Flask, request, jsonify, Response
    from flask_sock import Sock
except ImportError:
    print("Run: pip install flask flask-sock"); sys.exit(1)

HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".guardian")
for d in ("", "journals", "quarantine"):
    os.makedirs(os.path.join(DATA, d), exist_ok=True)
CFG_FILE = os.path.join(DATA, "config.json")
BLOCK_FILE = os.path.join(DATA, "blocklist.txt")
HASH_FILE = os.path.join(DATA, "bad_hashes.txt")   # one sha256 per line (your own list)


def find_root():
    for p in ("/storage/emulated/0", "/sdcard", os.path.join(HOME, "storage", "shared")):
        if os.path.isdir(p):
            return p
    return HOME

DEFAULTS = {
    "host": "127.0.0.1", "port": 5000, "token": "", "root": find_root(),
    "org_sources": ["", "Download", "Pictures", "Movies", "Music", "Documents", "DCIM"],
    "org_excludes": ["Android", "WhatsApp", "Telegram", ".GuardianTrash", "Organized"],
    "org_mode": "move", "proxy_on": False, "proxy_port": 8899, "proxy_block": True,
    "watch": True, "clip_watch": False, "notify": True, "auto_minutes": 0, "vt_key": "",
}
CFG = dict(DEFAULTS)
try:
    CFG.update(json.load(open(CFG_FILE)))
except Exception:
    pass
if not CFG["token"]:
    CFG["token"] = secrets.token_urlsafe(12)

def save_cfg():
    json.dump(CFG, open(CFG_FILE, "w"), indent=1)
save_cfg()

ROOT = CFG["root"]
TRASH = os.path.join(ROOT, ".GuardianTrash")
TRASH_IDX = os.path.join(TRASH, "index.json")
QDIR = os.path.join(DATA, "quarantine")

# ---------------------------------------------------------------- hub / log
class Hub:
    def __init__(self):
        self.qs = set(); self.lock = threading.Lock()
    def sub(self):
        q = queue.Queue(maxsize=300)
        with self.lock: self.qs.add(q)
        return q
    def unsub(self, q):
        with self.lock: self.qs.discard(q)
    def n(self):
        return len(self.qs)
    def pub(self, obj):
        with self.lock:
            for q in list(self.qs):
                try: q.put_nowait(obj)
                except queue.Full: pass

hub = Hub()
LOGS = deque(maxlen=400)

def log(msg, lvl="info"):
    e = {"t": "log", "ts": time.strftime("%H:%M:%S"), "lvl": lvl, "msg": msg}
    LOGS.append(e); hub.pub(e); print(f"[{e['ts']}] {lvl}: {msg}")

def notify(title, msg):
    if CFG["notify"]:
        try: subprocess.Popen(["termux-notification", "--title", title, "--content", msg])
        except Exception: pass

def sh(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)

def fmt(b):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024: return f"{b:.1f}{u}"
        b /= 1024
    return f"{b:.1f}PB"

# ---------------------------------------------------------------- jobs
JOBS = {}
class Cancelled(Exception): pass

def progress(name, pct, msg=""):
    j = JOBS[name]
    if j.get("cancel"): raise Cancelled()
    j["pct"], j["msg"] = pct, msg
    hub.pub({"t": "progress", "name": name, "pct": pct, "msg": msg})

def start_job(name, fn, *a):
    j = JOBS.get(name)
    if j and j["status"] == "running": return False
    JOBS[name] = {"status": "running", "pct": 0, "msg": "starting", "result": None, "started": time.time()}
    def run():
        try:
            res = fn(lambda p, m="": progress(name, p, m), *a)
            JOBS[name].update(status="done", pct=100, result=res, ended=time.time())
            log(f"{name}: finished", "ok")
        except Cancelled:
            JOBS[name].update(status="cancelled"); log(f"{name}: cancelled", "warn")
        except Exception as e:
            JOBS[name].update(status="error", msg=str(e)); log(f"{name} failed: {e}", "err")
        hub.pub({"t": "job", "name": name, "status": JOBS[name]["status"]})
    threading.Thread(target=run, daemon=True).start()
    return True

# ---------------------------------------------------------------- system stats
_prev_cpu = None
def cpu_usage():
    global _prev_cpu
    try:
        rows = {}
        for l in open("/proc/stat"):
            if l.startswith("cpu"):
                p = l.split(); v = list(map(int, p[1:9])); rows[p[0]] = (sum(v), v[3] + v[4])
    except Exception:
        return None
    out = {}
    if _prev_cpu:
        for k, (t, i) in rows.items():
            pt, pi = _prev_cpu.get(k, (t, i)); dt = t - pt
            out[k] = round(100 * (1 - (i - pi) / dt), 1) if dt > 0 else 0
    _prev_cpu = rows
    return out

_bat = {"t": 0, "d": {}}
def battery():
    if time.time() - _bat["t"] > 30:
        rc, o = sh("termux-battery-status", 8)
        try: _bat["d"] = json.loads(o)
        except Exception: _bat["d"] = {}
        _bat["t"] = time.time()
    return _bat["d"]

_ps = {"t": 0, "d": []}
def top_procs():
    if time.time() - _ps["t"] > 6:
        rc, o = sh("ps -A -o PID,RSS,NAME 2>/dev/null || ps -o pid,rss,comm", 6)
        rows = []
        for l in o.splitlines()[1:]:
            p = l.split(None, 2)
            if len(p) == 3 and p[1].isdigit():
                rows.append({"pid": p[0], "rss": int(p[1]) * 1024, "name": p[2]})
        _ps["d"] = sorted(rows, key=lambda r: -r["rss"])[:8]; _ps["t"] = time.time()
    return _ps["d"]

def get_stats():
    s = {}
    try:
        m = {}
        for l in open("/proc/meminfo"):
            k, v = l.split(":"); m[k] = int(v.split()[0]) * 1024
        s["ram"] = {"total": m["MemTotal"], "avail": m.get("MemAvailable", m["MemFree"]),
                    "cached": m.get("Cached", 0) + m.get("Buffers", 0)}
        s["swap"] = {"total": m.get("SwapTotal", 0), "free": m.get("SwapFree", 0)}
    except Exception:
        s["ram"] = s["swap"] = None
    s["cpu"] = cpu_usage()
    try: s["load"] = os.getloadavg()
    except Exception: s["load"] = None
    freqs = []
    for i in range(os.cpu_count() or 0):
        try: freqs.append(int(open(f"/sys/devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq").read()) // 1000)
        except Exception: break
    s["freq"] = freqs
    try:
        du = shutil.disk_usage(ROOT); s["disk"] = {"total": du.total, "used": du.used, "free": du.free}
    except Exception: s["disk"] = None
    try:
        s["up"] = int(float(open("/proc/uptime").read().split()[0]))
    except Exception: s["up"] = None
    s["bat"] = battery(); s["procs"] = top_procs(); s["cores"] = os.cpu_count()
    return s

# ---------------------------------------------------------------- file helpers
CATS = {
    "Photos": {"jpg", "jpeg", "png", "webp", "heic", "gif", "bmp", "dng", "raw"},
    "Videos": {"mp4", "mkv", "avi", "mov", "3gp", "webm", "flv"},
    "Audio": {"mp3", "m4a", "wav", "aac", "ogg", "flac", "opus", "amr"},
    "Documents": {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "odt", "rtf", "epub", "md"},
    "Archives": {"zip", "rar", "7z", "tar", "gz", "bz2", "xz"},
    "APKs": {"apk", "xapk", "apks"},
    "Code": {"py", "js", "json", "html", "css", "sh", "java", "c", "cpp", "sql"},
}
def ext_of(p): return os.path.splitext(p)[1].lower().lstrip(".")
def cat_of(p):
    e = ext_of(p)
    for c, s in CATS.items():
        if e in s: return c
    return "Other"

def photo_sub(p):
    l = p.lower()
    for k, v in (("screenshot", "Screenshots"), ("whatsapp", "WhatsApp"), ("telegram", "Telegram"),
                 ("instagram", "Instagram"), ("snapchat", "Snapchat"), ("camera", "Camera"), ("dcim", "Camera"),
                 ("download", "Downloads"), ("pictures", "Pictures")):
        if k in l: return v
    return "Other"

def doc_sub(p):
    e = ext_of(p)
    return {"pdf": "PDF", "doc": "Word", "docx": "Word", "xls": "Excel", "xlsx": "Excel", "csv": "Excel",
            "ppt": "PowerPoint", "pptx": "PowerPoint", "epub": "Books"}.get(e, "Text")

SKIP_TOP = {"Android"}
def walk(root=None, skip=()):
    root = root or ROOT
    for dp, dn, fn in os.walk(root, onerror=lambda e: None):
        if dp == root: dn[:] = [d for d in dn if d not in SKIP_TOP]
        dn[:] = [d for d in dn if d != ".GuardianTrash" and d not in skip]
        yield dp, dn, fn

def files(root=None, skip=()):
    for dp, dn, fn in walk(root, skip):
        for f in fn:
            p = os.path.join(dp, f)
            try:
                st = os.stat(p); yield p, st.st_size, st.st_mtime
            except OSError: pass

def safe(p):
    rp = os.path.realpath(p)
    ok = any(rp.startswith(os.path.realpath(r) + os.sep) for r in (ROOT, HOME))
    return ok and not rp.startswith(os.path.realpath(DATA) + os.sep)

JUNK_EXT = {"tmp", "temp", "log", "bak", "old", "dmp", "chk", "crash", "part", "crdownload", "cache", "trace", "swp"}
JUNK_NAME = re.compile(r"(crash|tombstone|anr[_-]|hs_err|core\.\d+|\.thumbdata|thumbs\.db|desktop\.ini|\.ds_store|^~|~$)", re.I)
JUNK_DIRS = {".thumbnails", "cache", ".cache", "temp", "tmp", "logs", ".trash", "lost.dir"}
def junk_reason(p, size):
    n = os.path.basename(p)
    if size == 0: return "Empty file"
    if ext_of(p) in JUNK_EXT: return "Temp/log/backup (." + ext_of(p) + ")"
    if JUNK_NAME.search(n): return "Crash/thumbnail/system junk"
    if os.path.basename(os.path.dirname(p)).lower() in JUNK_DIRS: return "In cache/temp folder"
    return None

# ---------------------------------------------------------------- trash
def trash_idx():
    try: return json.load(open(TRASH_IDX))
    except Exception: return {}

def trash_move(paths):
    os.makedirs(TRASH, exist_ok=True); idx = trash_idx(); done = 0; freed = 0
    for p in paths:
        if not safe(p) or not os.path.exists(p): continue
        try:
            size = os.path.getsize(p) if os.path.isfile(p) else 0
            tid = secrets.token_hex(4); dst = os.path.join(TRASH, tid + "_" + os.path.basename(p))
            shutil.move(p, dst)
            idx[tid] = {"orig": p, "trash": dst, "size": size, "ts": int(time.time())}
            done += 1; freed += size
        except Exception as e:
            log(f"trash failed {p}: {e}", "err")
    json.dump(idx, open(TRASH_IDX, "w"))
    log(f"Moved {done} items to Trash ({fmt(freed)})", "ok")
    return {"moved": done, "freed": freed}

def trash_restore(ids):
    idx = trash_idx(); n = 0
    for i in ids:
        e = idx.get(i)
        if not e or not os.path.exists(e["trash"]): continue
        dst = e["orig"]
        if os.path.exists(dst): dst = unique(dst)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(e["trash"], dst); idx.pop(i); n += 1
    json.dump(idx, open(TRASH_IDX, "w")); return n

def trash_empty():
    idx = trash_idx(); n = 0
    for i, e in idx.items():
        try:
            if os.path.isdir(e["trash"]): shutil.rmtree(e["trash"])
            elif os.path.exists(e["trash"]): os.remove(e["trash"])
            n += 1
        except Exception as ex: log(str(ex), "err")
    json.dump({}, open(TRASH_IDX, "w")); log(f"Trash emptied ({n} items)", "ok"); return n

def unique(dst):
    b, e = os.path.splitext(dst); i = 1
    while os.path.exists(dst): dst = f"{b}_{i}{e}"; i += 1
    return dst

# ---------------------------------------------------------------- storage scan
def job_storage(prog):
    cats = defaultdict(lambda: [0, 0]); big = []; junk = []; empty = []; n = 0; total = 0
    for dp, dn, fn in walk():
        if not dn and not fn and dp != ROOT: empty.append(dp)
        for f in fn:
            p = os.path.join(dp, f)
            try: sz = os.path.getsize(p)
            except OSError: continue
            n += 1; total += sz; c = cat_of(p); cats[c][0] += 1; cats[c][1] += sz
            big.append((sz, p))
            if len(big) > 400: big.sort(reverse=True); del big[60:]
            r = junk_reason(p, sz)
            if r and len(junk) < 4000: junk.append({"path": p, "size": sz, "reason": r})
            if n % 300 == 0: prog(min(90, n // 400), f"{n} files")
    big.sort(reverse=True)
    return {"files": n, "size": total, "cats": {k: {"count": v[0], "size": v[1]} for k, v in cats.items()},
            "big": [{"path": p, "size": s} for s, p in big[:40]], "junk": junk, "junk_size": sum(j["size"] for j in junk),
            "empty_dirs": empty[:500]}

def job_dupes(prog):
    by = defaultdict(list); n = 0
    for p, sz, _ in files():
        if sz >= 20480: by[sz].append(p)
        n += 1
        if n % 500 == 0: prog(20, f"indexing {n}")
    cand = {s: v for s, v in by.items() if len(v) > 1}
    groups = []; k = 0
    for s, ps in cand.items():
        k += 1; prog(20 + int(70 * k / max(1, len(cand))), f"hashing {k}/{len(cand)}")
        h = defaultdict(list)
        for p in ps:
            try:
                d = hashlib.sha1()
                with open(p, "rb") as f:
                    while True:
                        b = f.read(1 << 20)
                        if not b: break
                        d.update(b)
                h[d.hexdigest()].append(p)
            except OSError: pass
        for v in h.values():
            if len(v) > 1: groups.append({"size": s, "files": sorted(v)})
    groups.sort(key=lambda g: -g["size"] * (len(g["files"]) - 1))
    return {"groups": groups[:300], "wasted": sum(g["size"] * (len(g["files"]) - 1) for g in groups)}

# ---------------------------------------------------------------- organizer
def job_organize(prog, sources=None, excludes=None):
    sources = CFG["org_sources"] if sources is None else sources
    excludes = set(CFG["org_excludes"] if excludes is None else excludes)
    items = []; seen = set()
    for i, s in enumerate(sources):
        prog(int(90 * i / max(1, len(sources))), f"planning {s or 'root files'}")
        base = os.path.join(ROOT, s)
        if s == "":
            cand = [(os.path.join(ROOT, f)) for f in os.listdir(ROOT) if os.path.isfile(os.path.join(ROOT, f))]
        elif os.path.isdir(base):
            cand = []
            for dp, dn, fn in os.walk(base):
                dn[:] = [d for d in dn if d not in excludes and not d.startswith(".")]
                cand += [os.path.join(dp, f) for f in fn if not f.startswith(".")]
        else: continue
        for p in cand:
            if p in seen or any(("/" + e + "/") in p for e in excludes): continue
            seen.add(p); c = cat_of(p)
            if c == "Other": continue
            sub = photo_sub(p) if c in ("Photos", "Videos") else doc_sub(p) if c == "Documents" else ""
            dst = os.path.join(ROOT, "Organized", c, sub, os.path.basename(p))
            if os.path.abspath(os.path.dirname(dst)) == os.path.abspath(os.path.dirname(p)): continue
            try: sz = os.path.getsize(p)
            except OSError: continue
            items.append({"src": p, "dst": dst, "cat": c, "sub": sub, "size": sz})
    summary = defaultdict(lambda: [0, 0])
    for it in items: summary[it["cat"] + ("/" + it["sub"] if it["sub"] else "")][0] += 1; summary[it["cat"] + ("/" + it["sub"] if it["sub"] else "")][1] += it["size"]
    return {"items": items[:20000], "summary": {k: {"count": v[0], "size": v[1]} for k, v in summary.items()}, "mode": CFG["org_mode"]}

def organize_apply(items, mode):
    journal = []; ok = 0
    for it in items:
        s, d = it["src"], it["dst"]
        if not (safe(s) and safe(d)) or not os.path.isfile(s): continue
        try:
            os.makedirs(os.path.dirname(d), exist_ok=True)
            if os.path.exists(d) and os.path.getsize(d) == os.path.getsize(s) and mode == "move":
                d2 = unique(d)
            else: d2 = unique(d)
            (shutil.copy2 if mode == "copy" else shutil.move)(s, d2)
            journal.append([s, d2, mode]); ok += 1
        except Exception as e: log(f"organize error {s}: {e}", "err")
    jf = os.path.join(DATA, "journals", time.strftime("%Y%m%d-%H%M%S") + ".json")
    json.dump(journal, open(jf, "w"))
    log(f"Organized {ok} files ({mode})", "ok"); return ok

def organize_undo():
    js = sorted(os.listdir(os.path.join(DATA, "journals")))
    if not js: return 0
    jf = os.path.join(DATA, "journals", js[-1]); n = 0
    for s, d, mode in json.load(open(jf)):
        try:
            if os.path.exists(d) and not os.path.exists(s):
                os.makedirs(os.path.dirname(s), exist_ok=True)
                if mode == "copy": os.remove(d)
                else: shutil.move(d, s)
                n += 1
        except Exception as e: log(str(e), "err")
    os.remove(jf); log(f"Undo: restored {n} files", "ok"); return n

# ---------------------------------------------------------------- privacy: secrets / sensitive files / EXIF
TEXT_EXT = {"txt", "json", "env", "csv", "log", "xml", "py", "js", "conf", "cfg", "ini", "yml", "yaml", "md", "pem", "key", "sh", "html", "properties", "bak", "sql"}
def luhn(s):
    d = [int(c) for c in s][::-1]
    return sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2]) % 10 == 0 if False else (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0

PATS = [
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "high"),
    ("AWS key", re.compile(r"AKIA[0-9A-Z]{16}"), "high"),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "high"),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"), "high"),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), "high"),
    ("Password/secret assignment", re.compile(r"(?i)(api[_-]?key|secret|passw(or)?d|token|apikey)\"?\s*[:=]\s*[\"']?[A-Za-z0-9_\-\/+=.]{8,}"), "med"),
    ("PAN number", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "med"),
    ("Aadhaar-like number", re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"), "low"),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "med"),
]
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SENS_NAME = re.compile(r"(aadhaar|aadhar|passport|pan[_ -]?card|password|passwd|bank|statement|seed|mnemonic|wallet|private|secret|id[_ -]?card|license|kyc|otp|credentials)", re.I)

def mask(s):
    s = s.strip()
    return s[:4] + "…" + "*" * 4 + s[-2:] if len(s) > 8 else "****"

def job_privacy(prog):
    res = []; n = 0
    for p, sz, _ in files():
        n += 1
        if n % 400 == 0: prog(min(90, n // 300), f"{n} files checked")
        if SENS_NAME.search(os.path.basename(p)) and cat_of(p) in ("Documents", "Photos", "Archives", "Other", "Code"):
            res.append({"path": p, "kind": "Sensitive file name", "risk": "med", "detail": os.path.basename(p)})
        if ext_of(p) in TEXT_EXT and 0 < sz < 2_000_000:
            try: txt = open(p, "r", errors="ignore").read()
            except OSError: continue
            for name, rx, risk in PATS:
                m = rx.search(txt)
                if m: res.append({"path": p, "kind": name, "risk": risk, "detail": mask(m.group(0))})
            for m in CARD.finditer(txt):
                d = re.sub(r"\D", "", m.group(0))
                if 13 <= len(d) <= 19 and luhn(d):
                    res.append({"path": p, "kind": "Possible card number", "risk": "high", "detail": mask(d)}); break
        if len(res) > 1500: break
    return {"items": res}

def jpeg_gps(path):
    try:
        with open(path, "rb") as f: d = f.read(131072)
        if d[:2] != b"\xff\xd8": return False
        i = 2
        while i + 4 < len(d) and d[i] == 0xFF:
            mk = d[i + 1]; ln = struct.unpack(">H", d[i + 2:i + 4])[0]
            if mk == 0xDA: break
            if mk == 0xE1 and d[i + 4:i + 10] == b"Exif\0\0":
                t = d[i + 10:i + 2 + ln]; e = "<" if t[:2] == b"II" else ">"
                off = struct.unpack(e + "I", t[4:8])[0]; cnt = struct.unpack(e + "H", t[off:off + 2])[0]
                for k in range(cnt):
                    tag = struct.unpack(e + "H", t[off + 2 + 12 * k:off + 4 + 12 * k])[0]
                    if tag == 0x8825:
                        g = struct.unpack(e + "I", t[off + 2 + 12 * k + 8:off + 2 + 12 * k + 12])[0]
                        return struct.unpack(e + "H", t[g:g + 2])[0] > 2
                return False
            i += 2 + ln
    except Exception: pass
    return False

def job_exif(prog):
    out = []; n = 0
    for p, sz, _ in files():
        if ext_of(p) in ("jpg", "jpeg"):
            n += 1
            if n % 100 == 0: prog(min(90, n // 40), f"{n} photos")
            if jpeg_gps(p): out.append({"path": p, "size": sz})
            if n > 8000: break
    return {"items": out, "scanned": n}

def exif_strip(paths):
    ok = 0; bk = os.path.join(DATA, "exif_backup"); os.makedirs(bk, exist_ok=True)
    for p in paths:
        if not safe(p): continue
        try:
            d = open(p, "rb").read(); out = d[:2]; i = 2
            while i + 4 < len(d) and d[i] == 0xFF:
                mk = d[i + 1]; ln = struct.unpack(">H", d[i + 2:i + 4])[0]
                if mk == 0xDA: break
                if not (mk == 0xE1 and d[i + 4:i + 10] == b"Exif\0\0"): out += d[i:i + 2 + ln]
                i += 2 + ln
            out += d[i:]
            shutil.copy2(p, os.path.join(bk, secrets.token_hex(3) + "_" + os.path.basename(p)))
            open(p, "wb").write(out); ok += 1
        except Exception as e: log(f"exif strip {p}: {e}", "err")
    log(f"Stripped location data from {ok} photos (backup in ~/.guardian/exif_backup)", "ok"); return ok

# ---------------------------------------------------------------- APK / apps
PERM_W = {"READ_SMS": 15, "RECEIVE_SMS": 15, "SEND_SMS": 15, "BIND_ACCESSIBILITY_SERVICE": 25, "SYSTEM_ALERT_WINDOW": 15,
          "REQUEST_INSTALL_PACKAGES": 10, "READ_CONTACTS": 8, "RECORD_AUDIO": 8, "CAMERA": 5, "ACCESS_FINE_LOCATION": 6,
          "READ_CALL_LOG": 12, "BIND_DEVICE_ADMIN": 20, "READ_PHONE_STATE": 4, "MANAGE_EXTERNAL_STORAGE": 8,
          "RECEIVE_BOOT_COMPLETED": 3, "WRITE_SETTINGS": 4, "REQUEST_DELETE_PACKAGES": 5, "QUERY_ALL_PACKAGES": 4,
          "BIND_NOTIFICATION_LISTENER_SERVICE": 15, "GET_ACCOUNTS": 5, "PROCESS_OUTGOING_CALLS": 10, "ACCESS_BACKGROUND_LOCATION": 8}

def bad_hashes():
    try: return set(l.strip().lower() for l in open(HASH_FILE) if l.strip())
    except Exception: return set()

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()

def analyze_apk(p, bh=None):
    r = {"path": p, "size": os.path.getsize(p), "perms": [], "score": 0, "why": []}
    try:
        r["sha256"] = sha256(p)
        if (bh or bad_hashes()) and r["sha256"] in (bh or bad_hashes()): r["score"] += 100; r["why"].append("Hash in your bad-hash list")
        if not zipfile.is_zipfile(p): r["score"] += 40; r["why"].append("Not a valid APK/zip")
        else:
            z = zipfile.ZipFile(p)
            man = z.read("AndroidManifest.xml").replace(b"\x00", b"")
            r["perms"] = sorted(set(m.decode() for m in re.findall(rb"android\.permission\.[A-Z_]+", man)))
            for pm in r["perms"]:
                w = PERM_W.get(pm.split(".")[-1])
                if w: r["score"] += w; r["why"].append(pm.split(".")[-1])
            if sum(1 for n in z.namelist() if re.match(r"classes\d*\.dex", n)) > 4: r["score"] += 5; r["why"].append("Many dex files")
    except Exception as e: r["why"].append("read error: " + str(e)[:60])
    if re.search(r"\.(jpg|png|pdf|doc|mp4|mp3)\.(apk|exe)$", p, re.I): r["score"] += 40; r["why"].append("Double extension trick")
    r["score"] = min(100, r["score"]); r["verdict"] = "HIGH" if r["score"] >= 60 else "MEDIUM" if r["score"] >= 30 else "LOW"
    return r

def vt_get(path):
    try:
        rq = Request("https://www.virustotal.com/api/v3/" + path, headers={"x-apikey": CFG["vt_key"]})
        return json.loads(urlopen(rq, timeout=15).read())["data"]["attributes"]
    except Exception: return None

def job_apks(prog, vt=False):
    apks = [p for p, _, _ in files() if ext_of(p) in ("apk", "xapk", "apks")]
    bh = bad_hashes(); out = []
    for i, p in enumerate(apks):
        prog(int(80 * i / max(1, len(apks))), os.path.basename(p)); out.append(analyze_apk(p, bh))
    out.sort(key=lambda r: -r["score"])
    if vt and CFG["vt_key"]:
        for i, r in enumerate(out[:15]):
            prog(80 + i, "VirusTotal " + os.path.basename(r["path"]))
            a = vt_get("files/" + r.get("sha256", ""))
            if a:
                st = a.get("last_analysis_stats", {}); r["vt"] = st
                if st.get("malicious", 0) > 0: r["score"] = 100; r["verdict"] = "HIGH"; r["why"].append(f"VirusTotal: {st['malicious']} engines flag it")
            time.sleep(15)
    return {"items": out}

RISKY_NAME = re.compile(r"(cleaner|booster|battery.?saver|flashlight|spy|tracker|hack|crack|mod\b|free.?(vpn|money|cash|followers)|wallpaper|ram.?(cleaner|booster))", re.I)
def job_apps(prog):
    rc, o = sh("pm list packages -3 -f 2>/dev/null || cmd package list packages -3 -f", 20)
    pk = re.findall(r"package:(?:(.*?)=)?([\w.]+)\s*$", o, re.M)
    if not pk: return {"items": [], "error": "Could not list apps from Termux (Android blocks it). Try: adb wireless debugging / Shizuku, or use Settings > Privacy > Permission manager."}
    items = []; can_dump = True
    for i, (path, name) in enumerate(pk):
        prog(int(90 * i / len(pk)), name); perms = []
        if can_dump:
            rc, d = sh(f"dumpsys package {name}", 10)
            if "Permission Denial" in d or rc != 0: can_dump = False
            else: perms = sorted(set(m for m in re.findall(r"android\.permission\.([A-Z_]+): granted=true", d)))
        score = sum(PERM_W.get(x, 0) for x in perms); why = [x for x in perms if x in PERM_W]
        if RISKY_NAME.search(name): score += 10; why.append("Name looks like cleaner/booster/spy type")
        items.append({"pkg": name, "apk": path, "perms": perms, "score": min(100, score), "why": why})
    items.sort(key=lambda r: -r["score"])
    return {"items": items, "perms_available": can_dump}

# ---------------------------------------------------------------- network
TCP_ST = {"01": "ESTABLISHED", "02": "SYN_SENT", "06": "TIME_WAIT", "08": "CLOSE_WAIT", "0A": "LISTEN"}
def hex_ip(h):
    if len(h) == 8: return socket.inet_ntoa(bytes.fromhex(h)[::-1])
    b = b"".join(bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8))
    ip = ipaddress.IPv6Address(b); return str(ip.ipv4_mapped or ip)

def job_network(prog):
    conns = []; err = None
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for l in open(f).read().splitlines()[1:]:
                p = l.split(); la, lp = p[1].split(":"); ra, rp = p[2].split(":")
                rip = hex_ip(ra); ip = ipaddress.ip_address(rip)
                conns.append({"local": f"{hex_ip(la)}:{int(lp, 16)}", "remote": f"{rip}:{int(rp, 16)}",
                              "state": TCP_ST.get(p[3], p[3]), "public": not (ip.is_private or ip.is_loopback or ip.is_unspecified)})
        except Exception as e: err = str(e)
    if not conns:
        rc, o = sh("netstat -tn 2>/dev/null", 8)
        if o.strip(): return {"raw": o, "items": []}
        return {"items": [], "error": "Android blocks /proc/net on this device: " + str(err)}
    rc, w = sh("termux-wifi-connectioninfo", 8)
    try: wifi = json.loads(w)
    except Exception: wifi = None
    return {"items": conns, "wifi": wifi, "listening": [c for c in conns if c["state"] == "LISTEN"]}

# ---------------------------------------------------------------- web shield
BLOCK = set()
def load_block():
    global BLOCK
    try: BLOCK = set(l.strip().lower() for l in open(BLOCK_FILE) if l.strip())
    except Exception: BLOCK = set()
load_block()

def job_blocklist(prog):
    srcs = ["https://urlhaus.abuse.ch/downloads/hostfile/", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"]
    s = set(BLOCK)
    for i, u in enumerate(srcs):
        prog(30 + 30 * i, u)
        try:
            for l in urlopen(Request(u, headers={"User-Agent": "Mozilla/5.0"}), timeout=40).read().decode("utf8", "ignore").splitlines():
                p = l.split()
                if len(p) >= 2 and p[0] in ("127.0.0.1", "0.0.0.0") and p[1] not in ("localhost", "0.0.0.0", "local"): s.add(p[1].lower())
        except Exception as e: log(f"blocklist {u}: {e}", "warn")
    open(BLOCK_FILE, "w").write("\n".join(sorted(s))); load_block()
    return {"domains": len(BLOCK)}

def blocked(host):
    h = host.lower().strip(".")
    while h:
        if h in BLOCK: return True
        h = h.split(".", 1)[1] if "." in h else ""
    return False

SUSP_TLD = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov", "icu", "buzz", "country", "loan", "work", "rest"}
KW = ["login", "verify", "secure", "account", "update", "wallet", "bank", "free", "gift", "prize", "claim", "kyc", "reward", "bonus"]
BRANDS = ["paypal", "google", "facebook", "instagram", "whatsapp", "amazon", "flipkart", "paytm", "phonepe", "sbi", "hdfc", "icici", "binance", "netflix", "apple", "microsoft"]
SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at"}

def reg_domain(h):
    p = h.split(".")
    if len(p) >= 3 and p[-2] in ("co", "com", "org", "net", "gov", "ac") and len(p[-1]) == 2: return ".".join(p[-3:])
    return ".".join(p[-2:])

def heur(host, url=""):
    s = 0; why = []
    try: ipaddress.ip_address(host); s += 30; why.append("IP address instead of domain")
    except ValueError: pass
    if "xn--" in host: s += 25; why.append("Punycode (look-alike characters)")
    if host.rsplit(".", 1)[-1] in SUSP_TLD: s += 15; why.append("Risky TLD")
    if host.count(".") >= 4: s += 10; why.append("Too many subdomains")
    k = [w for w in KW if w in host]
    if k: s += min(24, 8 * len(k)); why.append("Bait words: " + ",".join(k))
    rd = reg_domain(host)
    for b in BRANDS:
        if b in host and not rd.startswith(b + "."): s += 30; why.append(f"Pretends to be {b}"); break
    if host in SHORT: s += 10; why.append("URL shortener")
    if "@" in url.split("//", 1)[-1].split("/")[0]: s += 30; why.append("@ trick in URL")
    if blocked(host): s += 100; why.append("In malware/tracker blocklist")
    return s, why

def check_url(url, deep=True):
    if "://" not in url: url = "http://" + url
    u = urlparse(url); host = (u.hostname or "").lower()
    score, why = heur(host, url)
    if u.scheme != "https": score += 10; why.append("Not HTTPS")
    info = {"url": url, "host": host}
    if deep and host:
        try:
            cur = url
            for _ in range(5):
                rq = Request(cur, headers={"User-Agent": "Mozilla/5.0"}, method="HEAD")
                class NoRedir(__import__("urllib.request").request.HTTPRedirectHandler):
                    def redirect_request(self, *a, **k): return None
                op = __import__("urllib.request").request.build_opener(NoRedir)
                try: r = op.open(rq, timeout=8); info["status"] = r.status; break
                except Exception as e:
                    loc = getattr(e, "headers", None) and e.headers.get("Location")
                    if loc and 300 <= getattr(e, "code", 0) < 400:
                        cur = __import__("urllib.parse").parse.urljoin(cur, loc); continue
                    info["status"] = getattr(e, "code", str(e)[:50]); break
            info["final"] = cur
            fh = urlparse(cur).hostname or ""
            if fh and fh != host:
                s2, w2 = heur(fh, cur); score += s2; why += [f"Redirects to {fh}: {x}" for x in w2]
        except Exception: pass
        if u.scheme == "https":
            try:
                with socket.create_connection((host, u.port or 443), timeout=6) as sk:
                    with ssl.create_default_context().wrap_socket(sk, server_hostname=host) as ss:
                        info["tls"] = ss.version()
            except ssl.SSLError as e: score += 40; why.append("TLS/certificate problem: " + str(e)[:60])
            except Exception: pass
        if CFG["vt_key"]:
            a = vt_get("urls/" + base64.urlsafe_b64encode(url.encode()).decode().strip("="))
            if a:
                st = a.get("last_analysis_stats", {}); info["vt"] = st
                if st.get("malicious", 0): score += 60; why.append(f"VirusTotal: {st['malicious']} engines flag it")
    info.update(score=min(100, score), why=why, verdict="DANGEROUS" if score >= 60 else "SUSPICIOUS" if score >= 30 else "Looks OK")
    return info

PLOG = deque(maxlen=300)
class Proxy(threading.Thread):
    daemon = True
    def __init__(self): super().__init__(); self.run_flag = True; self.srv = None
    def run(self):
        try:
            self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.srv.bind(("127.0.0.1", CFG["proxy_port"])); self.srv.listen(50); self.srv.settimeout(1)
        except Exception as e: log(f"proxy cannot start: {e}", "err"); return
        log(f"Web shield proxy on 127.0.0.1:{CFG['proxy_port']} (set as Wi-Fi proxy)", "ok")
        while self.run_flag:
            try: c, _ = self.srv.accept()
            except socket.timeout: continue
            except Exception: break
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()
        self.srv.close()
    def handle(self, c):
        up = None
        try:
            c.settimeout(20); data = c.recv(65536)
            if not data: return
            method, target, _ = data.split(b"\r\n", 1)[0].decode("latin1").split(" ", 2)
            if method == "CONNECT": host, port = target.rsplit(":", 1); port = int(port)
            else: u = urlparse(target); host = u.hostname; port = u.port or 80
            sc, why = heur(host or "")
            bl = blocked(host or "")
            e = {"t": "proxy", "ts": time.strftime("%H:%M:%S"), "host": host, "score": sc, "why": why, "blocked": bool(bl and CFG["proxy_block"])}
            PLOG.append(e); hub.pub(e)
            if e["blocked"]:
                c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<h2>Blocked by PhoneGuardian</h2>"); notify("Blocked site", host); return
            if sc >= 30: log(f"Suspicious site visited: {host} ({'; '.join(why)})", "warn")
            up = socket.create_connection((host, port), timeout=15)
            if method == "CONNECT": c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else: up.sendall(data)
            socks = [c, up]
            while True:
                r, _, _ = select.select(socks, [], [], 60)
                if not r: break
                for s in r:
                    d = s.recv(65536)
                    if not d: return
                    (up if s is c else c).sendall(d)
        except Exception: pass
        finally:
            for s in (c, up):
                try: s and s.close()
                except Exception: pass

PROXY = None
def proxy_set(on):
    global PROXY
    CFG["proxy_on"] = on; save_cfg()
    if on and not (PROXY and PROXY.is_alive()): PROXY = Proxy(); PROXY.start()
    if not on and PROXY: PROXY.run_flag = False

# ---------------------------------------------------------------- background watchers
def watcher():
    dl = os.path.join(ROOT, "Download"); known = set()
    try: known = set(os.listdir(dl))
    except Exception: pass
    last_clip = ""; last_auto = time.time(); last_alert = 0
    while True:
        time.sleep(10)
        try:
            if CFG["watch"] and os.path.isdir(dl):
                now = set(os.listdir(dl))
                for f in now - known:
                    p = os.path.join(dl, f)
                    if f.endswith((".crdownload", ".part", ".tmp")): continue
                    log(f"New download: {f}")
                    if ext_of(f) in ("apk", "xapk"):
                        r = analyze_apk(p)
                        log(f"APK {f}: {r['verdict']} ({r['score']}) {', '.join(r['why'][:4])}", "warn" if r["score"] >= 30 else "info")
                        if r["score"] >= 30: notify("Risky APK downloaded", f"{f}: {r['verdict']}")
                    elif re.search(r"\.(jpg|png|pdf|doc|mp4)\.(apk|exe|scr|bat)$", f, re.I):
                        log(f"Double-extension file: {f}", "err"); notify("Dangerous file", f)
                known = now
            if CFG["clip_watch"]:
                rc, c = sh("termux-clipboard-get", 5); c = c.strip()
                if c != last_clip and re.match(r"https?://\S+$", c):
                    last_clip = c; r = check_url(c, deep=False)
                    log(f"Clipboard link {r['host']}: {r['verdict']} ({r['score']})", "warn" if r["score"] >= 30 else "info")
                    if r["score"] >= 30: notify("Suspicious link copied", f"{r['host']}: {r['verdict']}")
            if CFG["auto_minutes"] and time.time() - last_auto > CFG["auto_minutes"] * 60:
                last_auto = time.time(); start_job("storage", job_storage); start_job("apks", job_apks)
            st = get_stats()
            if st["ram"] and time.time() - last_alert > 600 and st["ram"]["avail"] / st["ram"]["total"] < 0.08:
                last_alert = time.time(); log("RAM very low (<8% free)", "warn"); notify("Low RAM", "Close some apps")
        except Exception as e: log(f"watcher: {e}", "err")

def stats_pusher():
    while True:
        time.sleep(2)
        if hub.n():
            try: hub.pub({"t": "stats", "d": get_stats()})
            except Exception: pass

# ---------------------------------------------------------------- web app
app = Flask(__name__); sock = Sock(app)
def auth():
    return (request.headers.get("X-Token") or request.args.get("t")) == CFG["token"]

@app.before_request
def guard():
    if request.path.startswith("/api") and not auth(): return jsonify(error="unauthorized"), 401

@app.route("/")
def index(): return Response(HTML, mimetype="text/html")

@sock.route("/ws")
def ws(w):
    if request.args.get("t") != CFG["token"]: return
    q = hub.sub()
    try:
        w.send(json.dumps({"t": "hello"}))
        while True:
            try: w.send(json.dumps(q.get(timeout=25)))
            except queue.Empty: w.send(json.dumps({"t": "ping"}))
    except Exception: pass
    finally: hub.unsub(q)

@app.route("/api/state")
def api_state():
    return jsonify(jobs={k: {x: v[x] for x in ("status", "pct", "msg")} for k, v in JOBS.items()}, cfg={k: v for k, v in CFG.items() if k != "token"},
                   logs=list(LOGS)[-100:], root=ROOT, blocklist=len(BLOCK), proxy=bool(PROXY and PROXY.is_alive()))

@app.route("/api/result/<name>")
def api_result(name): return jsonify(JOBS.get(name, {}).get("result"))

JOBFN = {"storage": job_storage, "dupes": job_dupes, "organize": job_organize, "privacy": job_privacy, "exif": job_exif,
         "apks": job_apks, "apps": job_apps, "network": job_network, "blocklist": job_blocklist}
@app.route("/api/job/<name>", methods=["POST"])
def api_job(name):
    if name not in JOBFN: return jsonify(error="unknown"), 404
    b = request.get_json(silent=True) or {}
    args = ()
    if name == "organize": args = (b.get("sources"), b.get("excludes"))
    if name == "apks": args = (bool(b.get("vt")),)
    return jsonify(started=start_job(name, JOBFN[name], *args))

@app.route("/api/cancel/<name>", methods=["POST"])
def api_cancel(name):
    if name in JOBS: JOBS[name]["cancel"] = True
    return jsonify(ok=1)

@app.route("/api/trash", methods=["GET", "POST"])
def api_trash():
    if request.method == "POST": return jsonify(trash_move(request.json.get("paths", [])))
    return jsonify([dict(id=k, **v) for k, v in trash_idx().items()])

@app.route("/api/trash/restore", methods=["POST"])
def api_restore(): return jsonify(restored=trash_restore(request.json.get("ids", [])))

@app.route("/api/trash/empty", methods=["POST"])
def api_empty(): return jsonify(deleted=trash_empty())

@app.route("/api/organize/apply", methods=["POST"])
def api_org_apply():
    b = request.json; plan = (JOBS.get("organize") or {}).get("result") or {}
    sel = set(b.get("srcs") or []); items = [i for i in plan.get("items", []) if not sel or i["src"] in sel]
    return jsonify(done=organize_apply(items, b.get("mode", CFG["org_mode"])))

@app.route("/api/organize/undo", methods=["POST"])
def api_org_undo(): return jsonify(restored=organize_undo())

@app.route("/api/quarantine", methods=["GET", "POST"])
def api_quar():
    if request.method == "POST":
        n = 0
        for p in request.json.get("paths", []):
            if safe(p) and os.path.isfile(p):
                shutil.move(p, os.path.join(QDIR, secrets.token_hex(3) + "_" + os.path.basename(p) + ".quarantined"))
                with open(os.path.join(QDIR, "index.txt"), "a") as f: f.write(p + "\n")
                n += 1
        log(f"Quarantined {n} files", "ok"); return jsonify(moved=n)
    return jsonify([{"name": f, "size": os.path.getsize(os.path.join(QDIR, f))} for f in os.listdir(QDIR) if f.endswith(".quarantined")])

@app.route("/api/quarantine/delete", methods=["POST"])
def api_qdel():
    n = 0
    for f in request.json.get("names", []):
        p = os.path.join(QDIR, os.path.basename(f))
        if os.path.exists(p): os.remove(p); n += 1
    return jsonify(deleted=n)

@app.route("/api/checkurl", methods=["POST"])
def api_checkurl(): return jsonify(check_url(request.json.get("url", ""), request.json.get("deep", True)))

@app.route("/api/exif/strip", methods=["POST"])
def api_exif_strip(): return jsonify(done=exif_strip(request.json.get("paths", [])))

@app.route("/api/config", methods=["POST"])
def api_cfg():
    b = request.json
    for k in ("org_sources", "org_excludes", "org_mode", "proxy_block", "watch", "clip_watch", "notify", "auto_minutes", "vt_key", "proxy_port"):
        if k in b: CFG[k] = b[k]
    save_cfg(); log("Settings saved"); return jsonify(ok=1)

@app.route("/api/proxy", methods=["POST"])
def api_proxy(): proxy_set(bool(request.json.get("on"))); return jsonify(ok=1)

@app.route("/api/proxylog")
def api_plog(): return jsonify(list(PLOG)[-150:])

@app.route("/api/block", methods=["POST"])
def api_block():
    b = request.json; d = b.get("domain", "").strip().lower()
    if d:
        if b.get("remove"): BLOCK.discard(d)
        else: BLOCK.add(d)
        open(BLOCK_FILE, "w").write("\n".join(sorted(BLOCK)))
    return jsonify(count=len(BLOCK))

@app.route("/api/tool/<name>", methods=["POST"])
def api_tool(name):
    if name == "notify": notify("PhoneGuardian", "Test notification"); return jsonify(ok=1)
    if name == "wakelock": sh("termux-wake-lock" if request.json.get("on") else "termux-wake-unlock"); return jsonify(ok=1)
    if name == "mediascan":
        sh(f"termux-media-scan -r {ROOT}", 60); log("Media scan requested", "ok"); return jsonify(ok=1)
    return jsonify(error="unknown"), 404

@app.route("/api/report")
def api_report():
    rep = {k: v.get("result") for k, v in JOBS.items() if v.get("result")}; rep["stats"] = get_stats()
    return Response(json.dumps(rep, indent=1), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=guardian_report.json"})

HTML = r"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>PhoneGuardian</title><style>
:root{--bg:#0e1116;--c:#171c24;--b:#2a3340;--t:#e6edf3;--m:#8b98a8;--g:#3fb950;--y:#d29922;--r:#f85149;--a:#4c9aff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--t);font:14px system-ui,sans-serif}
header{position:sticky;top:0;background:var(--c);border-bottom:1px solid var(--b);padding:8px 10px;z-index:5}
h1{font-size:16px;margin:0 0 6px}.tabs{display:flex;gap:6px;overflow-x:auto}.tabs button{white-space:nowrap}
button{background:#232b36;color:var(--t);border:1px solid var(--b);border-radius:8px;padding:7px 10px;font-size:13px}
button.p{background:var(--a);border-color:var(--a);color:#fff}button.d{background:#3b1a1c;border-color:var(--r)}button.on{outline:2px solid var(--a)}
main{padding:10px}section{display:none}section.show{display:block}.card{background:var(--c);border:1px solid var(--b);border-radius:10px;padding:10px;margin:0 0 10px}
.row{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}.bar{height:10px;background:#242c38;border-radius:6px;overflow:hidden;margin:3px 0 8px}.bar i{display:block;height:100%;background:var(--g)}
.sc{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:12px}td,th{border-bottom:1px solid var(--b);padding:4px 6px;text-align:left;vertical-align:top;word-break:break-all}
.m{color:var(--m)}.hi{color:var(--r)}.me{color:var(--y)}.lo{color:var(--g)}input,select,textarea{background:#0b0f14;color:var(--t);border:1px solid var(--b);border-radius:8px;padding:7px;width:100%}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:8px}#log{height:60vh;overflow:auto;font:12px monospace;white-space:pre-wrap}.pb{height:4px;background:var(--a);width:0;transition:.3s}
label{display:flex;align-items:center;gap:6px;margin:5px 0}label input{width:auto}
</style></head><body>
<header><h1>🛡️ PhoneGuardian <span class=m id=conn>…</span></h1><div class=pb id=pb></div>
<div class=tabs id=tabs></div></header><main>
<section id=dash><div class=card id=sysc>Loading…</div><div class=card><b>Quick actions</b><div class=row>
<button class=p onclick=all()>▶ Run all scans</button><button onclick="run('storage')">Storage</button><button onclick="run('privacy')">Privacy</button><button onclick="run('apks')">APKs</button><button onclick="run('apps')">Apps</button><button onclick="run('network')">Network</button></div><div id=prog class=m></div></div>
<div class=card><b>Top memory users</b><div id=procs class=m></div></div></section>
<section id=storage><div class=card><div class=row><button class=p onclick="run('storage')">Scan storage</button><button onclick="run('dupes')">Find duplicates</button><button onclick="cancel('storage')">Cancel</button><button onclick="api('tool/mediascan','POST',{})">Refresh gallery</button></div><div id=st_sum></div></div>
<div class=card><b>🗑 Junk &amp; crash files</b> <span class=m>(select, then confirm)</span><div class=row><button onclick="selAll('junkT',1)">Select all</button><button onclick="selAll('junkT',0)">None</button><button class=d onclick="trashSel('junkT')">Move selected to Trash</button></div><div id=junkT class=sc></div></div>
<div class=card><b>Biggest files</b><div id=bigT class=sc></div><div class=row><button class=d onclick="trashSel('bigT')">Trash selected</button></div></div>
<div class=card><b>Duplicates</b> <span class=m>(first copy is kept unchecked)</span><div id=dupT class=sc></div><div class=row><button class=d onclick="trashSel('dupT')">Trash selected duplicates</button></div></div>
<div class=card><b>Empty folders</b><div id=emptyT class=m></div><div class=row><button class=d onclick="trashSel('emptyT')">Trash selected</button></div></div></section>
<section id=organize><div class=card><b>Smart Organizer</b><p class=m>Sorts into Organized/Photos/(Camera, Screenshots, WhatsApp…), Videos, Audio, Documents, APKs, Archives. Preview first, nothing moves until you press Apply. Undo available.</p>
<label>Source folders (comma separated, empty = loose files in root)</label><input id=o_src><label>Skip folders</label><input id=o_exc>
<label>Mode</label><select id=o_mode><option value=move>Move</option><option value=copy>Copy (safe)</option></select>
<div class=row><button class=p onclick=plan()>1. Build plan</button><button class=d onclick=applyPlan()>2. Apply</button><button onclick=undoOrg()>↩ Undo last</button></div></div>
<div class=card id=orgR></div></section>
<section id=privacy><div class=card><div class=row><button class=p onclick="run('privacy')">Scan for leaked secrets / ID docs</button><button onclick="run('exif')">Find photos with GPS location</button></div><p class=m>Looks for API keys, passwords, private keys, card/PAN/Aadhaar-like numbers and sensitive file names.</p></div>
<div class=card><b>Findings</b><div id=privT class=sc></div><div class=row><button class=d onclick="trashSel('privT')">Trash selected</button><button onclick=quarSel('privT')>Quarantine selected</button></div></div>
<div class=card><b>Photos containing GPS</b><div id=exifT class=sc></div><div class=row><button class=p onclick=stripSel()>Remove location from selected</button></div></div></section>
<section id=apps><div class=card><div class=row><button class=p onclick="run('apks')">Scan APK files</button><button onclick="run('apks',{vt:1})">+ VirusTotal</button><button onclick="run('apps')">Audit installed apps</button></div></div>
<div class=card><b>APK files</b><div id=apkT class=sc></div><div class=row><button onclick=quarSel('apkT')>Quarantine selected</button><button class=d onclick="trashSel('apkT')">Trash selected</button></div></div>
<div class=card><b>Installed apps</b><div id=appT class=sc></div></div></section>
<section id=network><div class=card><div class=row><button class=p onclick="run('network')">Check connections</button></div><div id=netW class=m></div></div><div class=card><b>Listening ports</b><div id=netL class=sc></div></div><div class=card><b>Connections</b><div id=netC class=sc></div></div></section>
<section id=web><div class=card><b>URL checker</b><input id=u placeholder="paste link e.g. paytm-kyc-update.xyz"><div class=row><button class=p onclick=chk(1)>Deep check</button><button onclick=chk(0)>Quick</button></div><div id=uR></div></div>
<div class=card><b>Live browsing shield</b><p class=m>Android Settings → Wi-Fi → your network → Proxy: Manual → <b>127.0.0.1</b> port <b id=pp>8899</b>. Every site you open is checked and blocked if in blocklist.</p>
<div class=row><button id=pxb onclick=togProxy()>Proxy: …</button><button onclick="run('blocklist')">Update blocklist</button><span class=m id=bl></span></div>
<div class=row><input id=bd placeholder=domain style="width:60%"><button onclick="blk(0)">Block</button><button onclick="blk(1)">Unblock</button></div><div id=plT class=sc></div></div></section>
<section id=trash><div class=card><b>Trash (restorable)</b><div id=trT class=sc></div><div class=row><button onclick=restoreSel()>Restore selected</button><button class=d onclick=emptyTrash()>Empty trash forever</button></div></div>
<div class=card><b>Quarantine</b><div id=qT class=sc></div><div class=row><button class=d onclick=qDel()>Delete selected</button></div></div></section>
<section id=settings><div class=card><b>Settings</b>
<label><input type=checkbox id=s_watch> Watch Download folder for risky files (background)</label>
<label><input type=checkbox id=s_clip> Check copied links (clipboard)</label>
<label><input type=checkbox id=s_not> Android notifications</label>
<label><input type=checkbox id=s_pb> Proxy blocks listed domains</label>
<label>Auto scan every N minutes (0 = off)</label><input id=s_auto type=number>
<label>VirusTotal API key (optional)</label><input id=s_vt type=password>
<div class=row><button class=p onclick=saveS()>Save</button><button onclick="api('tool/notify','POST',{})">Test notification</button><button onclick="api('tool/wakelock','POST',{on:1})">Wake-lock ON</button><button onclick="api('tool/wakelock','POST',{on:0})">OFF</button><button onclick="location='/api/report?t='+TOKEN">Download report</button></div></div></section>
<section id=logs><div class=card id=log></div></section></main>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fm=b=>{for(const u of['B','KB','MB','GB','TB']){if(b<1024)return b.toFixed(1)+u;b/=1024}return b.toFixed(1)+'PB'};
let TOKEN=new URLSearchParams(location.search).get('t')||localStorage.gt||'';localStorage.gt=TOKEN;
async function api(p,m='GET',b){const r=await fetch('/api/'+p,{method:m,headers:{'X-Token':TOKEN,'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});if(!r.ok)throw new Error(r.status);return r.json()}
const TABS=[['dash','📊 Dashboard'],['storage','💾 Storage'],['organize','🗂 Organize'],['privacy','🔒 Privacy'],['apps','📦 Apps/APK'],['network','🌐 Network'],['web','🛡 Web Shield'],['trash','♻ Trash'],['settings','⚙ Settings'],['logs','📜 Log']];
$('#tabs').innerHTML=TABS.map(t=>`<button data-t=${t[0]}>${t[1]}</button>`).join('');
function show(t){document.querySelectorAll('section').forEach(s=>s.classList.toggle('show',s.id==t));document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('on',b.dataset.t==t));if(t=='trash')loadTrash();if(t=='web')loadPlog()}
$('#tabs').onclick=e=>{if(e.target.dataset.t)show(e.target.dataset.t)};show('dash');
const tbl=(h,r)=>'<table><tr>'+h.map(x=>'<th>'+x+'</th>').join('')+'</tr>'+r.map(x=>'<tr>'+x.map(c=>'<td>'+c+'</td>').join('')+'</tr>').join('')+'</table>';
const ck=(p,on)=>`<input type=checkbox class=ck data-p="${esc(p)}" ${on?'checked':''}>`;
const sel=id=>[...document.querySelectorAll('#'+id+' .ck:checked')].map(x=>x.dataset.p);
function selAll(id,v){document.querySelectorAll('#'+id+' .ck').forEach(x=>x.checked=!!v)}
const rk=r=>`<span class=${r=='high'||r=='HIGH'?'hi':r=='med'||r=='MEDIUM'?'me':'lo'}>${r}</span>`;
async function run(n,b){try{await api('job/'+n,'POST',b||{});}catch(e){alert(e)}}
function all(){['storage','privacy','apks','apps','network'].forEach(n=>run(n))}
function cancel(n){api('cancel/'+n,'POST',{})}
async function trashSel(id){const p=sel(id);if(!p.length)return alert('Nothing selected');if(!confirm('Move '+p.length+' item(s) to Trash? You can restore them later.'))return;const r=await api('trash','POST',{paths:p});alert('Moved '+r.moved+' ('+fm(r.freed)+')');document.querySelectorAll('#'+id+' .ck:checked').forEach(x=>x.closest('tr').remove())}
async function quarSel(id){const p=sel(id);if(!p.length)return alert('Nothing selected');if(!confirm('Quarantine '+p.length+' file(s)?'))return;await api('quarantine','POST',{paths:p});alert('Done')}
async function stripSel(){const p=sel('exifT');if(!p.length)return alert('Nothing selected');if(!confirm('Remove EXIF/GPS from '+p.length+' photos? (backup kept privately)'))return;const r=await api('exif/strip','POST',{paths:p});alert('Cleaned '+r.done)}
function R(n){return api('result/'+n)}
const render={
storage(d){if(!d)return;$('#st_sum').innerHTML=`<p>${d.files} files · ${fm(d.size)} · junk ${fm(d.junk_size)}</p>`+Object.entries(d.cats).sort((a,b)=>b[1].size-a[1].size).map(([k,v])=>`<div>${k} <span class=m>${v.count} files, ${fm(v.size)}</span></div><div class=bar><i style="width:${Math.max(2,100*v.size/d.size)}%"></i></div>`).join('');
$('#junkT').innerHTML=tbl(['','File','Size','Why'],d.junk.map(j=>[ck(j.path,1),esc(j.path.replace(/^.*?(0|sdcard)\//,'')),fm(j.size),esc(j.reason)]));
$('#bigT').innerHTML=tbl(['','File','Size'],d.big.map(j=>[ck(j.path,0),esc(j.path),fm(j.size)]));
$('#emptyT').innerHTML=tbl(['','Folder'],d.empty_dirs.map(p=>[ck(p,1),esc(p)]))},
dupes(d){if(!d)return;$('#dupT').innerHTML=`<p>Wasted: ${fm(d.wasted)}</p>`+tbl(['','File','Size'],d.groups.flatMap((g,i)=>g.files.map((f,j)=>[ck(f,j>0),esc(f)+(j==0?' <span class=lo>(keep)</span>':''),fm(g.size)])))},
organize(d){if(!d)return;$('#orgR').innerHTML=`<b>Plan: ${d.items.length} files</b>`+tbl(['Folder','Files','Size'],Object.entries(d.summary).map(([k,v])=>['Organized/'+esc(k),v.count,fm(v.size)]))},
privacy(d){if(!d)return;$('#privT').innerHTML=tbl(['','Risk','Type','Where','Sample'],d.items.map(i=>[ck(i.path,0),rk(i.risk),esc(i.kind),esc(i.path),esc(i.detail)]))},
exif(d){if(!d)return;$('#exifT').innerHTML=`<p>${d.items.length} of ${d.scanned} photos have location</p>`+tbl(['','Photo','Size'],d.items.map(i=>[ck(i.path,1),esc(i.path),fm(i.size)]))},
apks(d){if(!d)return;$('#apkT').innerHTML=d.items.length?tbl(['','Risk','Score','APK','Reasons'],d.items.map(i=>[ck(i.path,i.score>=60),rk(i.verdict),i.score,esc(i.path)+'<br><span class=m>'+fm(i.size)+'</span>',esc(i.why.join(', '))])):'No APK files found'},
apps(d){if(!d)return;$('#appT').innerHTML=(d.error?'<p class=me>'+esc(d.error)+'</p>':'')+(d.perms_available===false?'<p class=me>Permissions unreadable without adb/Shizuku; names only.</p>':'')+tbl(['Score','Package','Risky permissions'],d.items.map(i=>[i.score,esc(i.pkg),esc(i.why.join(', '))]))},
network(d){if(!d)return;$('#netW').innerHTML=d.error?esc(d.error):d.wifi?`Wi-Fi: ${esc(d.wifi.ssid)} · IP ${esc(d.wifi.ip)} · ${esc(d.wifi.rssi)} dBm`:'';
$('#netL').innerHTML=tbl(['Local'],(d.listening||[]).map(c=>[esc(c.local)]));
$('#netC').innerHTML=d.raw?'<pre>'+esc(d.raw)+'</pre>':tbl(['Remote','State'],d.items.filter(c=>c.public).map(c=>[esc(c.remote),c.state]))},
blocklist(d){if(d)$('#bl').textContent=d.domains+' domains'}};
async function loadTrash(){const t=await api('trash');$('#trT').innerHTML=tbl(['','File','Size'],t.map(x=>[ck(x.id,0),esc(x.orig),fm(x.size)]));const q=await api('quarantine');$('#qT').innerHTML=tbl(['','File','Size'],q.map(x=>[ck(x.name,0),esc(x.name),fm(x.size)]))}
async function restoreSel(){const ids=sel('trT');if(!ids.length)return;await api('trash/restore','POST',{ids});loadTrash()}
async function emptyTrash(){if(!confirm('Permanently delete everything in Trash? This cannot be undone.'))return;await api('trash/empty','POST',{});loadTrash()}
async function qDel(){const n=sel('qT');if(!n.length||!confirm('Delete permanently?'))return;await api('quarantine/delete','POST',{names:n});loadTrash()}
async function plan(){await run('organize',{sources:$('#o_src').value.split(',').map(s=>s.trim()),excludes:$('#o_exc').value.split(',').map(s=>s.trim()).filter(Boolean)})}
async function applyPlan(){if(!confirm('Apply organizing plan now?'))return;const r=await api('organize/apply','POST',{mode:$('#o_mode').value});alert('Done: '+r.done+' files')}
async function undoOrg(){if(!confirm('Undo the last organize run?'))return;const r=await api('organize/undo','POST',{});alert('Restored '+r.restored)}
async function chk(deep){const u=$('#u').value.trim();if(!u)return;$('#uR').textContent='Checking…';const r=await api('checkurl','POST',{url:u,deep:!!deep});$('#uR').innerHTML=`<h3 class=${r.score>=60?'hi':r.score>=30?'me':'lo'}>${r.verdict} (${r.score}/100)</h3>`+(r.final&&r.final!=r.url?'<div class=m>Final: '+esc(r.final)+'</div>':'')+'<ul>'+r.why.map(w=>'<li>'+esc(w)+'</li>').join('')+'</ul>'}
let PX=false;async function togProxy(){await api('proxy','POST',{on:!PX});PX=!PX;pxUI()}
function pxUI(){$('#pxb').textContent='Proxy: '+(PX?'ON':'OFF');$('#pxb').className=PX?'on':''}
async function blk(rm){const d=$('#bd').value.trim();if(d)await api('block','POST',{domain:d,remove:rm})}
function plRow(e){return [e.ts,esc(e.host),e.blocked?'<span class=hi>BLOCKED</span>':e.score>=30?'<span class=me>'+e.score+'</span>':'<span class=lo>ok</span>',esc((e.why||[]).join(', '))]}
async function loadPlog(){const l=await api('proxylog');$('#plT').innerHTML=tbl(['Time','Host','Verdict','Why'],l.reverse().map(plRow))}
async function saveS(){await api('config','POST',{watch:$('#s_watch').checked,clip_watch:$('#s_clip').checked,notify:$('#s_not').checked,proxy_block:$('#s_pb').checked,auto_minutes:+$('#s_auto').value||0,vt_key:$('#s_vt').value});alert('Saved')}
const bar=(l,u,t,x='')=>`<div>${l} <span class=m>${x||fm(u)+' / '+fm(t)}</span></div><div class=bar><i style="width:${t?100*u/t:0}%;background:${u/t>.85?'var(--r)':u/t>.65?'var(--y)':'var(--g)'}"></i></div>`;
function sys(s){let h='';if(s.ram)h+=bar('RAM',s.ram.total-s.ram.avail,s.ram.total,fm(s.ram.total-s.ram.avail)+' used / '+fm(s.ram.total)+' · cache '+fm(s.ram.cached));
if(s.swap&&s.swap.total)h+=bar('Virtual RAM (swap/zram)',s.swap.total-s.swap.free,s.swap.total);else h+='<div class=m>Virtual RAM: none</div>';
if(s.cpu&&s.cpu.cpu!==undefined){h+=bar('CPU',s.cpu.cpu,100,s.cpu.cpu+'% · '+s.cores+' cores');h+='<div class=g2>'+Object.entries(s.cpu).filter(([k])=>k!='cpu').map(([k,v],i)=>'<div class=m>'+k+' '+v+'%'+(s.freq[i]?' · '+s.freq[i]+'MHz':'')+'</div>').join('')+'</div>'}else if(s.load)h+='<div>Load: '+s.load.map(x=>x.toFixed(2)).join(' ')+'</div>';
if(s.disk)h+=bar('Storage',s.disk.used,s.disk.total);
const b=s.bat||{};if(b.percentage!==undefined)h+=`<div>🔋 ${b.percentage}% ${b.status||''} · ${b.temperature??'?'}°C · ${b.plugged||''}</div>`;
if(s.up)h+=`<div class=m>Uptime ${Math.floor(s.up/3600)}h ${Math.floor(s.up%3600/60)}m</div>`;$('#sysc').innerHTML=h;
$('#procs').innerHTML=(s.procs||[]).map(p=>esc(p.name)+' — '+fm(p.rss)).join('<br>')}
function addLog(e){const d=$('#log');d.textContent+=`[${e.ts}] ${e.lvl.toUpperCase()} ${e.msg}\n`;d.scrollTop=d.scrollHeight}
function connect(){const w=new WebSocket((location.protocol=='https:'?'wss':'ws')+'://'+location.host+'/ws?t='+TOKEN);
w.onopen=()=>$('#conn').textContent='● live';w.onclose=()=>{$('#conn').textContent='○ reconnecting';setTimeout(connect,2000)};
w.onmessage=ev=>{const m=JSON.parse(ev.data);if(m.t=='stats')sys(m.d);else if(m.t=='log')addLog(m);
else if(m.t=='progress'){$('#pb').style.width=m.pct+'%';$('#prog').textContent=m.name+': '+m.msg}
else if(m.t=='job'){$('#pb').style.width='0';if(m.status=='done')R(m.name).then(render[m.name])}
else if(m.t=='proxy'&&$('#web').classList.contains('show')){const t=$('#plT table');if(t)t.insertAdjacentHTML('afterbegin','<tr>'+plRow(m).map(c=>'<td>'+c+'</td>').join('')+'</tr>')}}}
(async()=>{try{const s=await api('state');const c=s.cfg;$('#o_src').value=c.org_sources.join(',');$('#o_exc').value=c.org_excludes.join(',');$('#o_mode').value=c.org_mode;
$('#s_watch').checked=c.watch;$('#s_clip').checked=c.clip_watch;$('#s_not').checked=c.notify;$('#s_pb').checked=c.proxy_block;$('#s_auto').value=c.auto_minutes;$('#pp').textContent=c.proxy_port;
PX=s.proxy;pxUI();$('#bl').textContent=s.blocklist+' domains';s.logs.forEach(addLog);
for(const[n,j]of Object.entries(s.jobs))if(j.status=='done'&&render[n])R(n).then(render[n]);connect()}catch(e){document.body.innerHTML='<h3>Unauthorized — open the link printed in Termux (with ?t=TOKEN)</h3>'}})();
</script></body></html>"""

# ---------------------------------------------------------------- main
def serve():
    threading.Thread(target=watcher, daemon=True).start()
    threading.Thread(target=stats_pusher, daemon=True).start()
    if CFG["proxy_on"]: proxy_set(True)
    url = f"http://{'127.0.0.1' if CFG['host'] == '0.0.0.0' else CFG['host']}:{CFG['port']}/?t={CFG['token']}"
    print("\n🛡  PhoneGuardian running\n   Open in browser:", url, "\n"); log("Started", "ok")
    app.run(host=CFG["host"], port=CFG["port"], threaded=True, debug=False)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon", action="store_true"); ap.add_argument("--stop", action="store_true")
    ap.add_argument("--scan", choices=["storage", "privacy", "apks", "network", "apps"])
    ap.add_argument("--lan", action="store_true", help="listen on 0.0.0.0 (other devices on Wi-Fi)")
    a = ap.parse_args(); pid = os.path.join(DATA, "pid")
    if a.stop:
        try: os.kill(int(open(pid).read()), 15); print("stopped")
        except Exception as e: print("not running", e)
        sys.exit()
    if a.lan: CFG["host"] = "0.0.0.0"
    if a.scan:
        JOBS[a.scan] = {"status": "running", "pct": 0, "msg": ""}
        r = JOBFN[a.scan](lambda p, m="": print(f"\r{p}% {m[:50]}", end="")); print()
        if a.scan == "storage": print(f"{r['files']} files, {fmt(r['size'])}, junk {fmt(r['junk_size'])} ({len(r['junk'])} items)")
        else: print(json.dumps(r, indent=1)[:6000])
        sys.exit()
    if a.daemon:
        sh("termux-wake-lock")
        p = subprocess.Popen([sys.executable, os.path.abspath(__file__)] + (["--lan"] if a.lan else []),
                             stdout=open(os.path.join(DATA, "guardian.log"), "a"), stderr=subprocess.STDOUT, start_new_session=True)
        open(pid, "w").write(str(p.pid))
        print(f"Running in background (pid {p.pid}).\nOpen: http://127.0.0.1:{CFG['port']}/?t={CFG['token']}\nStop: python guardian.py --stop"); sys.exit()
    open(pid, "w").write(str(os.getpid())); serve()
