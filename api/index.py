#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SeekOne 服务网关（v8.7.1）
零第三方依赖，Python 3.8+。

能力：
  - 模型代理：/api/gateway/v1/chat/completions（流式透传，密钥只在服务端）
  - 匿名设备令牌：/api/gateway/register（按 IP / 设备 / 每日次数限额，防刷）
  - 云账号：register / login / me / logout / 注销
  - 云同步：/api/gateway/sync（偏好、记忆、对话文本备份；自动剔除密钥字段）
  - 崩溃与稳定性上报：/api/gateway/telemetry
  - 举报与反馈：/api/gateway/feedback
  - 内容安全前置拦截（违法内容关键词，可在 env 配置）
  - 版本检查：/api/gateway/version
  - 运营后台统计：/api/admin/stats、/api/admin/feedback（需 ADMIN_TOKEN）

运行：
  ZHIPU_API_KEY=xxx ADMIN_TOKEN=xxx python3 server.py
详细部署见 README.md。
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

VERSION = "8.7.1"
TZ_CN = timezone(timedelta(hours=8))

def env_int(name, default):
    try:
        return int(os.environ.get(name, str(default)))
    except Exception:
        return default

def env_bool(name, default=False):
    v = os.environ.get(name)
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")

HOST = os.environ.get("HOST", "0.0.0.0")
PORT = env_int("PORT", 8788)
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "seekone-gateway.db"))
UPSTREAM_KEY = (os.environ.get("ZHIPU_API_KEY") or "").strip()
UPSTREAM_BASE = (os.environ.get("ZHIPU_BASE") or "https://open.bigmodel.cn/api/paas/v4").strip().rstrip("/")
ADMIN_TOKEN = (os.environ.get("ADMIN_TOKEN") or "").strip()
INVITE_CODE = (os.environ.get("INVITE_CODE") or "").strip()
PUBLIC_BASE_URL = (os.environ.get("PUBLIC_BASE_URL") or "").strip().rstrip("/")
CORS_ORIGINS = [x.strip() for x in (os.environ.get("CORS_ORIGINS") or "*").split(",") if x.strip()]
DAILY_REQUEST_LIMIT = env_int("DAILY_REQUEST_LIMIT", 80)
USER_DAILY_LIMIT = env_int("USER_DAILY_LIMIT", 200)
PER_MINUTE_LIMIT = env_int("PER_MINUTE_LIMIT", 12)
REG_PER_IP_PER_DAY = env_int("REG_PER_IP_PER_DAY", 8)
TOKEN_TTL_DAYS = env_int("TOKEN_TTL_DAYS", 30)
DEVICE_PEPPER = (os.environ.get("DEVICE_PEPPER") or "seekone-device-binding-v1").strip()
# 免费云托管（如 Render 免费 Web Service）本地磁盘会随休眠/重启清空；
# 配置以下变量后，网关会把 SQLite 快照持久化到一个私有 GitHub 仓库，冷启动时自动恢复。
GH_DB_REPO = (os.environ.get("GITHUB_DB_REPO") or "").strip()       # 例如 seekon20715/seekone-gateway-data
GH_DB_TOKEN = (os.environ.get("GITHUB_DB_TOKEN") or "").strip()
GH_DB_PATH = (os.environ.get("GITHUB_DB_PATH") or "seekone_gateway.db").strip().strip("/")
GH_DB_BRANCH = (os.environ.get("GITHUB_DB_BRANCH") or "main").strip()
PHONE_RE = re.compile(r"^1[3-9]\d{9}$")
MAX_BODY_BYTES = env_int("MAX_BODY_BYTES", 16 * 1024 * 1024)
SYNC_MAX_BYTES = env_int("SYNC_MAX_BYTES", 2 * 1024 * 1024)
UPSTREAM_TIMEOUT = env_int("UPSTREAM_TIMEOUT", 150)
VERSION_FILE = os.environ.get("VERSION_FILE", "").strip()
ALLOWED_MODELS_DEFAULT = "glm-4.7-flash,glm-4-flash-250414,glm-z1-flash,glm-4.6v-flash,glm-4.1v-thinking-flash,glm-4v-flash,glm-5.3-flash"
ALLOWED_MODELS = set(x.strip() for x in (os.environ.get("ALLOWED_MODELS") or ALLOWED_MODELS_DEFAULT).split(",") if x.strip())
MODERATION_KEYWORDS_DEFAULT = "制作炸弹,制造炸药,制毒,冰毒配方,贩毒,儿童色情,恐怖袭击教程,买卖枪支,办假证,洗钱教程"
MODERATION_KEYWORDS = [x.strip() for x in (os.environ.get("MODERATION_KEYWORDS") or MODERATION_KEYWORDS_DEFAULT).split(",") if x.strip()]
SENSITIVE_KEYS = re.compile(r"(apikey|api_key|secret|token|password|zhipuKey|bochaKey|openaiKey|tencentSecret)", re.I)

DB_LOCK = threading.Lock()
MINUTE_BUCKETS = {}
MINUTE_LOCK = threading.Lock()

def now_ms():
    return int(time.time() * 1000)

def today_cn():
    return datetime.now(TZ_CN).strftime("%Y-%m-%d")

def sha256_hex(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def client_ip(handler):
    if env_bool("TRUST_PROXY", True):
        xff = handler.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        real = handler.headers.get("X-Real-IP")
        if real:
            return real.strip()
    return handler.client_address[0] if handler.client_address else "0.0.0.0"

def ip_hash(ip):
    salt = (os.environ.get("IP_HASH_SALT") or "seekone-ip-salt").encode("utf-8")
    return hmac.new(salt, str(ip).encode("utf-8"), hashlib.sha256).hexdigest()[:32]

def norm_phone(raw):
    digits = re.sub(r"\D", "", str(raw or ""))
    if len(digits) == 13 and digits.startswith("86"):
        digits = digits[2:]
    return digits

def mask_phone(phone):
    p = norm_phone(phone)
    return (p[:3] + "****" + p[-4:]) if len(p) == 11 else ""

def device_hash_of(device_id):
    return hmac.new(DEVICE_PEPPER.encode("utf-8"), str(device_id or "").strip().encode("utf-8"), hashlib.sha256).hexdigest()

_GH_LOCK = threading.Lock()
_GH_STATE = {"sha": None, "hash": "", "restored": False}


def _gh_api(method, url, payload=None, timeout=20):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + GH_DB_TOKEN,
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "SeekOne-Gateway/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
            return e.code, (json.loads(body) if body.strip() else {})
        except Exception:
            return e.code, {}


def _gh_contents_url():
    return "https://api.github.com/repos/%s/contents/%s" % (GH_DB_REPO, GH_DB_PATH)


def restore_db_from_github():
    """冷启动时从私有 GitHub 仓库恢复 SQLite 数据库。"""
    if not (GH_DB_REPO and GH_DB_TOKEN):
        return False
    try:
        code, d = _gh_api("GET", _gh_contents_url() + "?ref=" + GH_DB_BRANCH)
        if code == 404:
            sys.stderr.write("[gateway] cloud db not found yet, starting fresh\n")
            return False
        if code != 200 or not isinstance(d, dict) or "content" not in d:
            sys.stderr.write("[gateway] cloud db restore failed: http=%s\n" % code)
            return False
        raw = base64.b64decode(d.get("content") or "")
        if len(raw) < 100:
            return False
        dd = os.path.dirname(os.path.abspath(DB_PATH))
        if dd and not os.path.isdir(dd):
            os.makedirs(dd, exist_ok=True)
        for suf in ("-wal", "-shm"):
            try:
                if os.path.exists(DB_PATH + suf):
                    os.remove(DB_PATH + suf)
            except Exception:
                pass
        tmp = DB_PATH + ".restore"
        with open(tmp, "wb") as f:
            f.write(raw)
        os.replace(tmp, DB_PATH)
        with _GH_LOCK:
            _GH_STATE["sha"] = d.get("sha")
            _GH_STATE["hash"] = hashlib.sha256(raw).hexdigest()
            _GH_STATE["restored"] = True
        sys.stderr.write("[gateway] cloud db restored (%d bytes)\n" % len(raw))
        return True
    except Exception as e:
        sys.stderr.write("[gateway] cloud db restore error: %s\n" % e)
        return False


def _read_db_snapshot():
    try:
        ck = sqlite3.connect(DB_PATH, timeout=10)
        try:
            ck.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            ck.close()
    except Exception:
        pass
    with open(DB_PATH, "rb") as f:
        return f.read()


def sync_db_to_github():
    """把 SQLite 快照写入私有 GitHub 仓库（仅在内容变化时上传）。"""
    if not (GH_DB_REPO and GH_DB_TOKEN):
        return False
    with _GH_LOCK:
        try:
            raw = _read_db_snapshot()
        except Exception as e:
            sys.stderr.write("[gateway] db snapshot failed: %s\n" % e)
            return False
        h = hashlib.sha256(raw).hexdigest()
        if h == _GH_STATE["hash"]:
            return True
        b64 = base64.b64encode(raw).decode("ascii")
        sha = _GH_STATE["sha"]
        for attempt in range(2):
            payload = {"message": "gateway db sync " + time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), "content": b64, "branch": GH_DB_BRANCH}
            if sha:
                payload["sha"] = sha
            code, d = _gh_api("PUT", _gh_contents_url(), payload, timeout=30)
            if code in (200, 201):
                _GH_STATE["sha"] = ((d.get("content") or {}).get("sha")) or sha
                _GH_STATE["hash"] = h
                return True
            if code == 409 and attempt == 0:
                gc, gd = _gh_api("GET", _gh_contents_url() + "?ref=" + GH_DB_BRANCH)
                if gc == 200 and isinstance(gd, dict):
                    sha = gd.get("sha")
                    continue
            sys.stderr.write("[gateway] cloud db sync failed: http=%s %s\n" % (code, str(d)[:160]))
            break
    return False


class _TrackedConn:
    """包一层 sqlite3 连接：close 时若发生写入则同步数据库快照到云端。"""
    def __init__(self, raw):
        object.__setattr__(self, "_raw", raw)
        object.__setattr__(self, "_closed", False)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_raw"), name)

    def __setattr__(self, name, value):
        setattr(object.__getattribute__(self, "_raw"), name, value)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self._raw.commit()
        else:
            self._raw.rollback()
        self.close()

    def close(self):
        if object.__getattribute__(self, "_closed"):
            return
        raw = object.__getattribute__(self, "_raw")
        changed = False
        try:
            changed = raw.total_changes > 0
        except Exception:
            pass
        object.__setattr__(self, "_closed", True)
        try:
            raw.close()
        except Exception:
            pass
        if changed:
            try:
                sync_db_to_github()
            except Exception as e:
                sys.stderr.write("[gateway] cloud db persist error: %s\n" % e)


def db_conn():
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=8000")
    except Exception:
        pass
    if GH_DB_REPO and GH_DB_TOKEN:
        return _TrackedConn(c)
    return c

def init_db():
    d = os.path.dirname(os.path.abspath(DB_PATH))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    with DB_LOCK:
        c = db_conn()
        try:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS devices (
              device_hash TEXT PRIMARY KEY,
              token_hash TEXT NOT NULL,
              ip_hash TEXT,
              created_at INTEGER,
              last_seen INTEGER,
              expires_at INTEGER,
              day TEXT,
              req_count INTEGER DEFAULT 0,
              banned INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS users (
              id TEXT PRIMARY KEY,
              username TEXT UNIQUE NOT NULL,
              pw_salt TEXT NOT NULL,
              pw_hash TEXT NOT NULL,
              created_at INTEGER,
              deleted INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY,
              user_id TEXT NOT NULL,
              created_at INTEGER,
              expires_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS sync_data (
              user_id TEXT PRIMARY KEY,
              payload TEXT,
              updated_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS events (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              kind TEXT,
              name TEXT,
              detail TEXT,
              version TEXT,
              platform TEXT,
              ip_hash TEXT,
              created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS feedback (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id TEXT,
              category TEXT,
              text TEXT,
              contact TEXT,
              ip_hash TEXT,
              status TEXT DEFAULT 'open',
              created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS device_bindings (
              user_id TEXT PRIMARY KEY,
              device_hash TEXT UNIQUE NOT NULL,
              device_label TEXT,
              bound_at INTEGER,
              last_seen INTEGER
            );
            CREATE TABLE IF NOT EXISTS moderation_hits (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              text_hash TEXT,
              category TEXT,
              created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS reg_log (
              ip_hash TEXT,
              day TEXT,
              count INTEGER DEFAULT 0,
              PRIMARY KEY (ip_hash, day)
            );
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            """)
            # v8.7.0 增量迁移：手机号绑定 + 设备一对一绑定
            ucols = [r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()]
            for col, decl in (("phone", "TEXT"), ("nickname", "TEXT"), ("phone_bound_at", "INTEGER")):
                if col not in ucols:
                    c.execute("ALTER TABLE users ADD COLUMN %s %s" % (col, decl))
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone ON users(phone) WHERE phone IS NOT NULL AND phone <> '' AND deleted=0")
            c.commit()
        finally:
            c.close()

def json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")

def sanitize_sync_obj(obj):
    """剔除任何疑似密钥字段，避免用户把 Key 同步到云端。"""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SENSITIVE_KEYS.search(str(k)):
                continue
            out[k] = sanitize_sync_obj(v)
        return out
    if isinstance(obj, list):
        return [sanitize_sync_obj(x) for x in obj]
    if isinstance(obj, str):
        return obj[:12000]
    return obj

def check_moderation(text):
    t = str(text or "")
    for kw in MODERATION_KEYWORDS:
        if kw and kw in t:
            return kw
    return None

def extract_user_text(messages):
    """取最后一条用户消息中的文本部分用于内容安全预检，避免把系统提示也算进去。"""
    if not isinstance(messages, list):
        return ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                return c
            if isinstance(c, list):
                parts = []
                for p in c:
                    if isinstance(p, dict) and p.get("type") == "text":
                        parts.append(str(p.get("text") or ""))
                return "\n".join(parts)
            return ""
    return ""


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SeekOneGateway/" + VERSION

    def log_message(self, fmt, *args):
        # 不打印用户内容，只保留简短访问日志
        try:
            sys.stderr.write("[%s] %s\n" % (datetime.now(TZ_CN).strftime("%H:%M:%S"), fmt % args))
        except Exception:
            pass

    # ---------- 基础响应 ----------
    def cors_origin(self):
        origin = self.headers.get("Origin") or ""
        if not origin:
            return "*"
        if "*" in CORS_ORIGINS:
            return "*"
        if origin in CORS_ORIGINS:
            return origin
        return CORS_ORIGINS[0] if CORS_ORIGINS else ""

    def common_headers(self):
        origin = self.cors_origin()
        self.send_header("Access-Control-Allow-Origin", origin or "*")
        if origin and origin != "*":
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With, X-Admin-Token")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def send_json(self, status, obj, extra_headers=None):
        body = json_bytes(obj)
        self.send_response(status)
        self.common_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def err(self, status, code, message):
        self.send_json(status, {"ok": False, "error": {"code": code, "message": message}})

    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except Exception:
            length = 0
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("body_too_large")
        if length == 0:
            return b""
        return self.rfile.read(length)

    def read_json(self):
        raw = self.read_body()
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError("invalid_json")

    def do_OPTIONS(self):
        self.send_response(204)
        self.common_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    # ---------- 鉴权 ----------
    def bearer_token(self):
        h = self.headers.get("Authorization") or ""
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        return ""

    def auth_any(self):
        """解析匿名设备令牌或云账号会话，返回 dict(kind, token_hash, device_hash/user_id, day, req_count, daily_limit) 或 None"""
        tok = self.bearer_token()
        if not tok:
            return None
        th = sha256_hex(tok)
        now = now_ms()
        c = db_conn()
        try:
            row = c.execute("SELECT * FROM devices WHERE token_hash=? AND expires_at>?", (th, now)).fetchone()
            if row:
                if row["banned"]:
                    return {"kind": "device", "banned": True}
                c.execute("UPDATE devices SET last_seen=? WHERE device_hash=?", (now, row["device_hash"]))
                c.commit()
                return {"kind": "device", "device_hash": row["device_hash"], "token_hash": th, "day": row["day"], "req_count": row["req_count"] or 0, "daily_limit": DAILY_REQUEST_LIMIT}
            s = c.execute("SELECT s.user_id, u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.deleted=0", (th, now)).fetchone()
            if s:
                return {"kind": "user", "user_id": s["user_id"], "username": s["username"], "token_hash": th, "daily_limit": USER_DAILY_LIMIT}
            return None
        finally:
            c.close()

    def auth_user_only(self):
        a = self.auth_any()
        if not a:
            self.err(401, "unauthorized", "请先登录云账号")
            return None
        if a.get("banned"):
            self.err(403, "banned", "当前设备已被限制使用")
            return None
        if a["kind"] != "user":
            self.err(401, "login_required", "请先登录云账号")
            return None
        return a

    # ---------- 配额与频率 ----------
    def quota_check_and_consume(self, auth):
        if auth.get("banned"):
            self.err(403, "banned", "当前设备已被限制使用")
            return False
        th = auth["token_hash"]
        now = time.time()
        with MINUTE_LOCK:
            arr = MINUTE_BUCKETS.get(th) or []
            arr = [t for t in arr if now - t < 60]
            if len(arr) >= PER_MINUTE_LIMIT:
                self.err(429, "rate_limited", "请求过于频繁，请稍等几秒再试")
                return False
            arr.append(now)
            MINUTE_BUCKETS[th] = arr
            if len(MINUTE_BUCKETS) > 5000:
                # 简单清理
                for k in list(MINUTE_BUCKETS.keys())[:1000]:
                    if not MINUTE_BUCKETS[k] or now - MAX_SAFE_MAX(MINUTE_BUCKETS[k]) > 120:
                        MINUTE_BUCKETS.pop(k, None)
        day = today_cn()
        c = db_conn()
        try:
            if auth["kind"] == "device":
                row = c.execute("SELECT day, req_count FROM devices WHERE device_hash=?", (auth["device_hash"],)).fetchone()
                if not row:
                    self.err(401, "unauthorized", "设备令牌已失效，请重试")
                    return False
                cnt = row["req_count"] or 0
                if row["day"] != day:
                    cnt = 0
                if cnt >= auth["daily_limit"]:
                    self.err(429, "quota_exceeded", "今日免费额度已用完，明天再来或登录云账号领取更多额度")
                    return False
                c.execute("UPDATE devices SET day=?, req_count=? WHERE device_hash=?", (day, cnt + 1, auth["device_hash"]))
                c.commit()
            else:
                # 云账号按当日 usage 事件估算请求次数（events kind=chat_request）
                row = c.execute("SELECT COUNT(*) AS n FROM events WHERE kind='chat_request' AND name=? AND detail LIKE ?", (auth["user_id"], "day:" + day + "%")).fetchone()
                cnt = int(row["n"] if row else 0)
                if cnt >= auth["daily_limit"]:
                    self.err(429, "quota_exceeded", "今日额度已用完，明天再来")
                    return False
                c.execute("INSERT INTO events(kind,name,detail,version,platform,ip_hash,created_at) VALUES('chat_request',?,?,?,?,?,?)",
                          (auth["user_id"], "day:" + day + "|model:pending", VERSION, "gateway", "", now_ms()))
                c.commit()
            return True
        finally:
            c.close()

    def refund_quota(self, auth):
        """上游限流/故障不算用户额度：把刚扣掉的一次退回。"""
        if not auth:
            return
        try:
            day = today_cn()
            c = db_conn()
            try:
                if auth.get("kind") == "device":
                    c.execute("UPDATE devices SET req_count = CASE WHEN req_count>0 THEN req_count-1 ELSE 0 END WHERE device_hash=? AND day=?", (auth.get("device_hash"), day))
                elif auth.get("kind") == "user":
                    c.execute("DELETE FROM events WHERE id = (SELECT MAX(id) FROM events WHERE kind='chat_request' AND name=? AND detail LIKE ?)", (auth.get("user_id"), "day:" + day + "%"))
                c.commit()
            finally:
                c.close()
        except Exception:
            pass

    # ---------- GET 路由 ----------
    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/api/gateway/health" or path == "/health":
                return self.send_json(200, {"ok": True, "service": "SeekOne Gateway", "version": VERSION, "upstreamConfigured": bool(UPSTREAM_KEY), "time": now_ms()})
            if path == "/api/gateway/version":
                info = {"ok": True, "version": VERSION, "versionCode": env_int("APP_VERSION_CODE", 79), "minSupported": env_int("MIN_SUPPORTED_VERSION_CODE", 70), "notes": os.environ.get("VERSION_NOTES", "v8.7.1 免费云端账号版：已内置官方账号服务，安装后可直接手机号注册登录（一机一号）。")}
                if VERSION_FILE and os.path.isfile(VERSION_FILE):
                    try:
                        with open(VERSION_FILE, "r", encoding="utf-8") as f:
                            ext = json.load(f)
                        if isinstance(ext, dict):
                            info.update(ext)
                            info["ok"] = True
                    except Exception:
                        pass
                return self.send_json(200, info)
            if path == "/api/gateway/account/me":
                a = self.auth_user_only()
                if not a:
                    return
                qs = parse_qs(parsed.query)
                did = str((qs.get("deviceId") or [""])[0]).strip()
                c = db_conn()
                try:
                    u = c.execute("SELECT * FROM users WHERE id=?", (a["user_id"],)).fetchone()
                    s = c.execute("SELECT updated_at FROM sync_data WHERE user_id=?", (a["user_id"],)).fetchone()
                    b = c.execute("SELECT * FROM device_bindings WHERE user_id=?", (a["user_id"],)).fetchone()
                finally:
                    c.close()
                if not u:
                    return self.err(401, "unauthorized", "账号不存在")
                dev = {"bound": bool(b), "boundAt": b["bound_at"] if b else 0, "deviceLabel": (b["device_label"] if b else "") or "", "currentDevice": bool(b and did and b["device_hash"] == device_hash_of(did))}
                return self.send_json(200, {"ok": True, "user": self._public_user(u), "device": dev, "syncUpdatedAt": s["updated_at"] if s else 0})
            if path == "/api/gateway/sync":
                a = self.auth_user_only()
                if not a:
                    return
                c = db_conn()
                try:
                    row = c.execute("SELECT payload, updated_at FROM sync_data WHERE user_id=?", (a["user_id"],)).fetchone()
                finally:
                    c.close()
                if not row:
                    return self.send_json(200, {"ok": True, "data": None, "updatedAt": 0})
                try:
                    data = json.loads(row["payload"] or "null")
                except Exception:
                    data = None
                return self.send_json(200, {"ok": True, "data": data, "updatedAt": row["updated_at"] or 0})
            if path == "/api/admin/stats":
                return self.admin_stats()
            if path == "/api/admin/feedback":
                if not self.admin_ok():
                    return self.err(404, "not_found", "接口不存在")
                return self.admin_feedback(parsed)
            if path == "/":
                return self.send_json(200, {"ok": True, "service": "SeekOne Gateway", "version": VERSION})
            return self.err(404, "not_found", "接口不存在")
        except Exception:
            self.log_exception()
            return self.err(500, "internal_error", "服务暂时不可用，请稍后重试")

    # ---------- POST / PUT / DELETE ----------
    def do_POST(self):
        try:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path == "/api/gateway/register":
                return self.h_register()
            if path in ("/api/gateway/v1/chat/completions", "/api/gateway/chat/completions"):
                return self.h_chat()
            if path == "/api/gateway/account/register":
                return self.h_account_register()
            if path == "/api/gateway/account/login":
                return self.h_account_login()
            if path == "/api/gateway/account/logout":
                return self.h_account_logout()
            if path == "/api/gateway/account/rebind":
                return self.h_account_rebind()
            if path == "/api/gateway/account/unbind":
                return self.h_account_unbind()
            if path == "/api/gateway/telemetry":
                return self.h_telemetry()
            if path == "/api/gateway/feedback":
                return self.h_feedback()
            if path == "/api/gateway/sync":
                return self.h_sync_put()
            return self.err(404, "not_found", "接口不存在")
        except ValueError as e:
            msg = str(e)
            if msg == "body_too_large":
                return self.err(413, "too_large", "请求体过大")
            return self.err(400, "bad_request", "请求参数格式不正确")
        except Exception:
            self.log_exception()
            return self.err(500, "internal_error", "服务暂时不可用，请稍后重试")

    def do_PUT(self):
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/api/gateway/sync":
                return self.h_sync_put()
            return self.err(404, "not_found", "接口不存在")
        except ValueError:
            return self.err(400, "bad_request", "请求参数格式不正确")
        except Exception:
            self.log_exception()
            return self.err(500, "internal_error", "服务暂时不可用，请稍后重试")

    def do_DELETE(self):
        try:
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/api/gateway/sync":
                a = self.auth_user_only()
                if not a:
                    return
                c = db_conn()
                try:
                    c.execute("DELETE FROM sync_data WHERE user_id=?", (a["user_id"],))
                    c.commit()
                finally:
                    c.close()
                return self.send_json(200, {"ok": True})
            if path == "/api/gateway/account":
                return self.h_account_delete()
            return self.err(404, "not_found", "接口不存在")
        except Exception:
            self.log_exception()
            return self.err(500, "internal_error", "服务暂时不可用，请稍后重试")

    # ---------- 匿名设备令牌 ----------
    def h_register(self):
        if not UPSTREAM_KEY and not env_bool("ALLOW_NO_UPSTREAM", False):
            return self.err(503, "service_unavailable", "服务正在配置中，请稍后再试")
        body = self.read_json()
        device_id = str(body.get("deviceId") or "").strip()[:128]
        if len(device_id) < 8:
            device_id = "dev_" + secrets.token_hex(12)
        invite = str(body.get("inviteCode") or "").strip()
        if INVITE_CODE and not hmac.compare_digest(invite, INVITE_CODE):
            return self.err(403, "invite_required", "当前为邀请公测，请填写邀请码")
        ip = client_ip(self)
        ih = ip_hash(ip)
        dh = sha256_hex(device_id)
        now = now_ms()
        exp = now + TOKEN_TTL_DAYS * 86400 * 1000
        day = today_cn()
        token = secrets.token_urlsafe(32)
        th = sha256_hex(token)
        c = db_conn()
        try:
            existing = c.execute("SELECT device_hash, created_at, day, req_count FROM devices WHERE device_hash=?", (dh,)).fetchone()
            if not existing:
                rl = c.execute("SELECT count FROM reg_log WHERE ip_hash=? AND day=?", (ih, day)).fetchone()
                used = (rl["count"] if rl else 0)
                if used >= REG_PER_IP_PER_DAY:
                    return self.err(429, "register_limited", "当前网络注册次数已达上限，请稍后再试")
                if rl:
                    c.execute("UPDATE reg_log SET count=count+1 WHERE ip_hash=? AND day=?", (ih, day))
                else:
                    c.execute("INSERT INTO reg_log(ip_hash, day, count) VALUES(?,?,1)", (ih, day))
                c.execute("INSERT INTO devices(device_hash, token_hash, ip_hash, created_at, last_seen, expires_at, day, req_count) VALUES(?,?,?,?,?,?,?,0)",
                          (dh, th, ih, now, now, exp, day))
            else:
                cnt = existing["req_count"] or 0
                if existing["day"] != day:
                    cnt = 0
                c.execute("UPDATE devices SET token_hash=?, ip_hash=?, last_seen=?, expires_at=?, day=?, req_count=? WHERE device_hash=?",
                          (th, ih, now, exp, day, cnt, dh))
            c.commit()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "token": token, "expiresAt": exp, "deviceId": device_id,
                                    "quota": {"dailyRequests": DAILY_REQUEST_LIMIT, "remaining": max(0, DAILY_REQUEST_LIMIT - (existing["req_count"] if existing and existing["day"] == day else 0))}})

    # ---------- 模型代理 ----------
    def h_chat(self):
        if not UPSTREAM_KEY:
            return self.err(503, "upstream_not_configured", "服务正在配置中，请稍后再试")
        auth = self.auth_any()
        if not auth:
            return self.err(401, "unauthorized", "请先完成设备初始化")
        try:
            body = self.read_json()
        except ValueError:
            return self.err(400, "bad_request", "请求参数格式不正确")
        model = str(body.get("model") or "")
        if model not in ALLOWED_MODELS:
            return self.send_json(400, {"error": {"code": "model_not_allowed", "message": "当前服务暂不支持该模型"}})
        text = extract_user_text(body.get("messages"))
        hit = check_moderation(text)
        if hit:
            c = db_conn()
            try:
                c.execute("INSERT INTO moderation_hits(text_hash, category, created_at) VALUES(?,?,?)", (sha256_hex(text)[:16], hit[:40], now_ms()))
                c.commit()
            finally:
                c.close()
            return self.send_json(400, {"error": {"code": "moderation_blocked", "message": "内容包含不支持的表述，请修改后重试"}})
        if not self.quota_check_and_consume(auth):
            return
        # 记录未知模型用于统计（仅更新最后一条 chat_request 的 detail，避免存内容）
        upstream_url = UPSTREAM_BASE + "/chat/completions"
        payload = dict(body)
        payload["model"] = model
        data = json_bytes(payload)
        req = urllib.request.Request(upstream_url, data=data, method="POST", headers={
            "Authorization": "Bearer " + UPSTREAM_KEY,
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if body.get("stream") else "application/json",
            "User-Agent": "SeekOneGateway/" + VERSION,
        })
        stream = bool(body.get("stream"))
        try:
            resp = urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT)
        except urllib.error.HTTPError as e:
            try:
                raw = e.read()
            except Exception:
                raw = b""
            status = e.code
            if status == 429:
                self.refund_quota(auth)
                return self.send_json(429, {"error": {"code": "1305", "message": "当前通道访问高峰，请稍后重试"}})
            if status in (400, 413):
                self.refund_quota(auth)
                try:
                    j = json.loads(raw.decode("utf-8"))
                    msg = ((j.get("error") or {}).get("message") or "请求无效")[:200]
                except Exception:
                    msg = "请求无效"
                return self.send_json(400, {"error": {"code": "upstream_bad_request", "message": msg}})
            if status in (401, 403):
                self.refund_quota(auth)
                sys.stderr.write("[gateway] upstream auth error %s\n" % status)
                return self.send_json(502, {"error": {"code": "upstream_error", "message": "服务暂时不可用，请稍后重试"}})
            if status == 504:
                self.refund_quota(auth)
                return self.send_json(504, {"error": {"code": "upstream_timeout", "message": "回答超时，请重试"}})
            self.refund_quota(auth)
            return self.send_json(502, {"error": {"code": "upstream_error", "message": "服务暂时不可用，请稍后重试"}})
        except Exception:
            self.refund_quota(auth)
            return self.send_json(502, {"error": {"code": "upstream_error", "message": "服务暂时不可用，请稍后重试"}})

        try:
            if stream:
                self.send_response(200)
                self.common_headers()
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                resp.read = resp.read  # noqa
                while True:
                    chunk = resp.read(2048)
                    if not chunk:
                        break
                    # HTTP/1.1 chunked 编码
                    self.wfile.write(("%X\r\n" % len(chunk)).encode("ascii"))
                    self.wfile.write(chunk)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                self.close_connection = True
            else:
                raw = resp.read()
                self.send_response(200)
                self.common_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            try:
                resp.close()
            except Exception:
                pass

    # ---------- 云账号 ----------
    def _hash_password(self, password, salt_hex):
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120000)
        return dk.hex()

    def _public_user(self, u):
        phone = u["phone"] if "phone" in u.keys() else ""
        phone = phone or ""
        nickname = (u["nickname"] if "nickname" in u.keys() else "") or ""
        if not nickname:
            nickname = ("SeekOne 用户 " + phone[-4:]) if phone else (u["username"] or "SeekOne 用户")
        return {"id": u["id"], "username": u["username"], "nickname": nickname,
                "phone": mask_phone(phone), "phoneMasked": mask_phone(phone), "phoneBound": bool(phone),
                "phoneVerified": False,
                "createdAt": u["created_at"]}

    def _device_info(self, c, user_id, device_id):
        dh = device_hash_of(device_id) if device_id else ""
        b = c.execute("SELECT * FROM device_bindings WHERE user_id=?", (user_id,)).fetchone()
        return {"bound": bool(b), "boundAt": b["bound_at"] if b else 0,
                "deviceLabel": (b["device_label"] if b else "") or "",
                "currentDevice": bool(b and dh and b["device_hash"] == dh)}

    def _rate_guard(self, bucket, limit=20):
        ip = client_ip(self)
        key = bucket + ":" + ip_hash(ip)
        with MINUTE_LOCK:
            arr = MINUTE_BUCKETS.get(key) or []
            now = time.time()
            arr = [t for t in arr if now - t < 60]
            if len(arr) >= limit:
                return False
            arr.append(now)
            MINUTE_BUCKETS[key] = arr
        return True

    def _read_device(self, body, required=True):
        did = str(body.get("deviceId") or "").strip()
        label = str(body.get("deviceLabel") or "").strip()[:64]
        if required and len(did) < 8:
            return None, None, self.err(400, "device_required", "缺少设备标识，请更新到最新版 App 后重试")
        return did, label, None

    def _create_session(self, user_id):
        token = secrets.token_urlsafe(32)
        now = now_ms()
        exp = now + TOKEN_TTL_DAYS * 86400 * 1000
        c = db_conn()
        try:
            c.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES(?,?,?,?)",
                      (sha256_hex(token), user_id, now, exp))
            c.commit()
        finally:
            c.close()
        return token, exp

    def _auth_response(self, c, user_row, device_id):
        """统一返回：会话令牌 + 公开用户信息 + 当前设备绑定状态。"""
        token, exp = self._create_session(user_row["id"])
        # 重新读取，确保设备绑定字段最新
        u = c.execute("SELECT * FROM users WHERE id=?", (user_row["id"],)).fetchone()
        return {"ok": True, "token": token, "expiresAt": exp, "user": self._public_user(u),
                "device": self._device_info(c, u["id"], device_id)}

    def _verify_credentials(self, body, allow_username=True):
        raw_id = str(body.get("phone") or body.get("username") or "").strip()
        password = str(body.get("password") or "")
        if not raw_id or not password:
            self.err(400, "bad_request", "请填写手机号和密码")
            return None
        phone = norm_phone(raw_id)
        c = db_conn()
        try:
            if PHONE_RE.match(phone):
                u = c.execute("SELECT * FROM users WHERE phone=? AND deleted=0", (phone,)).fetchone()
            elif allow_username:
                u = c.execute("SELECT * FROM users WHERE username=? AND deleted=0", (raw_id,)).fetchone()
            else:
                u = None
        finally:
            c.close()
        if not u:
            self.err(401, "bad_credentials", "手机号或密码不正确")
            return None
        ph = self._hash_password(password, u["pw_salt"])
        if not hmac.compare_digest(ph, u["pw_hash"]):
            self.err(401, "bad_credentials", "手机号或密码不正确")
            return None
        return u

    def _bind_device_or_error(self, c, user_row, dh, label):
        """校验并建立一对一设备绑定。返回 (ok, code)；code 为空表示成功。"""
        now = now_ms()
        ub = c.execute("SELECT * FROM device_bindings WHERE user_id=?", (user_row["id"],)).fetchone()
        db = c.execute("SELECT * FROM device_bindings WHERE device_hash=?", (dh,)).fetchone()
        if ub and ub["device_hash"] != dh:
            when = ""
            try:
                when = datetime.fromtimestamp((ub["bound_at"] or 0) / 1000, TZ_CN).strftime("%Y-%m-%d")
            except Exception:
                pass
            msg = "这个账号已绑定另一台设备" + (("（" + when + " 绑定）") if when else "") + "，一个账号只能在一台手机上登录。换机请点「换绑到本机」。"
            self.err(409, "account_bound_other", msg)
            return False
        if db and db["user_id"] != user_row["id"]:
            self.err(409, "device_bound_other", "这台手机已经绑定了另一个 SeekOne 账号，一台手机只能绑定一个账号。请先在原账号中解绑。")
            return False
        if ub:
            c.execute("UPDATE device_bindings SET last_seen=?, device_label=CASE WHEN ?<>'' THEN ? ELSE device_label END WHERE user_id=?", (now, label, label, user_row["id"]))
        else:
            c.execute("INSERT INTO device_bindings(user_id, device_hash, device_label, bound_at, last_seen) VALUES(?,?,?,?,?)", (user_row["id"], dh, label, now, now))
            if user_row["phone"] and not user_row["phone_bound_at"]:
                c.execute("UPDATE users SET phone_bound_at=? WHERE id=?", (now, user_row["id"]))
        return True

    def h_account_register(self):
        body = self.read_json()
        if not self._rate_guard("acct_reg", 12):
            return self.err(429, "rate_limited", "操作太频繁，请稍后再试")
        phone = norm_phone(body.get("phone"))
        username = str(body.get("username") or "").strip()
        password = str(body.get("password") or "")
        if phone:
            if not PHONE_RE.match(phone):
                return self.err(400, "bad_phone", "请输入正确的 11 位手机号")
            username = "p_" + phone
        if not re.match(r"^[A-Za-z0-9_\u4e00-\u9fff]{3,24}$", username):
            return self.err(400, "bad_username", "手机号格式不正确" if phone else "用户名需为 3~24 位字母、数字、下划线或中文")
        if len(password) < 6 or len(password) > 72:
            return self.err(400, "bad_password", "密码长度需为 6~72 位")
        did, label, err = self._read_device(body, required=bool(phone))
        if err:
            return
        dh = device_hash_of(did) if did else ""
        uid = "u_" + secrets.token_hex(10)
        salt = secrets.token_hex(16)
        ph = self._hash_password(password, salt)
        now = now_ms()
        c = db_conn()
        try:
            if phone:
                exists = c.execute("SELECT id FROM users WHERE phone=? AND deleted=0", (phone,)).fetchone()
                if exists:
                    return self.err(409, "phone_exists", "这个手机号已经注册过了，请直接登录")
            exists = c.execute("SELECT id FROM users WHERE username=? AND deleted=0", (username,)).fetchone()
            if exists:
                return self.err(409, "user_exists", "这个账号名已被注册，请直接登录")
            if dh:
                db = c.execute("SELECT user_id FROM device_bindings WHERE device_hash=?", (dh,)).fetchone()
                if db:
                    return self.err(409, "device_bound_other", "这台手机已经绑定了另一个 SeekOne 账号，一台手机只能绑定一个账号。请先在原账号中解绑。")
            nickname = ("SeekOne 用户 " + phone[-4:]) if phone else username
            try:
                c.execute("INSERT INTO users(id, username, pw_salt, pw_hash, created_at, deleted, phone, nickname, phone_bound_at) VALUES(?,?,?,?,?,0,?,?,?)",
                          (uid, username, salt, ph, now, phone or None, nickname, now if phone else 0))
                if dh:
                    c.execute("INSERT INTO device_bindings(user_id, device_hash, device_label, bound_at, last_seen) VALUES(?,?,?,?,?)", (uid, dh, label, now, now))
                c.commit()
            except sqlite3.IntegrityError:
                return self.err(409, "user_exists", "这个手机号或设备已注册，请直接登录")
            u = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            resp = self._auth_response(c, u, did)
        finally:
            c.close()
        return self.send_json(200, resp)

    def h_account_login(self):
        body = self.read_json()
        if not self._rate_guard("acct_login", 30):
            return self.err(429, "rate_limited", "登录尝试太频繁，请稍后再试")
        u = self._verify_credentials(body)
        if not u:
            return
        did, label, err = self._read_device(body, required=bool(u["phone"]))
        if err:
            return
        dh = device_hash_of(did) if did else ""
        c = db_conn()
        try:
            if dh:
                if not self._bind_device_or_error(c, u, dh, label):
                    return
                c.commit()
            resp = self._auth_response(c, u, did)
        finally:
            c.close()
        return self.send_json(200, resp)

    def h_account_rebind(self):
        """换机：验证密码后，把账号从旧设备解绑并绑到当前设备。"""
        body = self.read_json()
        if not self._rate_guard("acct_rebind", 20):
            return self.err(429, "rate_limited", "操作太频繁，请稍后再试")
        u = self._verify_credentials(body)
        if not u:
            return
        did, label, err = self._read_device(body, required=True)
        if err:
            return
        dh = device_hash_of(did)
        now = now_ms()
        c = db_conn()
        try:
            db = c.execute("SELECT * FROM device_bindings WHERE device_hash=?", (dh,)).fetchone()
            if db and db["user_id"] != u["id"]:
                return self.err(409, "device_bound_other", "这台手机已经绑定了另一个 SeekOne 账号，请先在原账号中解绑。")
            c.execute("DELETE FROM device_bindings WHERE user_id=?", (u["id"],))
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
            c.execute("INSERT INTO device_bindings(user_id, device_hash, device_label, bound_at, last_seen) VALUES(?,?,?,?,?)", (u["id"], dh, label, now, now))
            c.execute("UPDATE users SET phone_bound_at=? WHERE id=? AND (phone_bound_at IS NULL OR phone_bound_at=0)", (now, u["id"]))
            c.commit()
            resp = self._auth_response(c, u, did)
        finally:
            c.close()
        return self.send_json(200, resp)

    def h_account_unbind(self):
        """解绑当前账号与手机的绑定，并让所有登录会话失效。"""
        a = self.auth_user_only()
        if not a:
            return
        body = self.read_json()
        password = str(body.get("password") or "")
        if not password:
            return self.err(400, "bad_request", "请输入账号密码确认解绑")
        c = db_conn()
        try:
            u = c.execute("SELECT * FROM users WHERE id=? AND deleted=0", (a["user_id"],)).fetchone()
            if not u:
                return self.err(401, "unauthorized", "账号不存在")
            ph = self._hash_password(password, u["pw_salt"])
            if not hmac.compare_digest(ph, u["pw_hash"]):
                return self.err(401, "bad_credentials", "密码不正确")
            c.execute("DELETE FROM device_bindings WHERE user_id=?", (u["id"],))
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
            c.commit()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "message": "已解绑本机，账号可在新设备登录"})

    def h_account_logout(self):
        tok = self.bearer_token()
        if tok:
            c = db_conn()
            try:
                c.execute("DELETE FROM sessions WHERE token_hash=?", (sha256_hex(tok),))
                c.commit()
            finally:
                c.close()
        return self.send_json(200, {"ok": True})

    def h_account_delete(self):
        a = self.auth_user_only()
        if not a:
            return
        try:
            body = self.read_json()
        except ValueError:
            body = {}
        c = db_conn()
        try:
            u = c.execute("SELECT * FROM users WHERE id=?", (a["user_id"],)).fetchone()
            if u:
                # 手机号账号注销需再次验证密码，避免登录态被他人拿到后恶意注销
                if u["phone"]:
                    pw = str((body or {}).get("password") or "")
                    if not pw:
                        return self.err(400, "password_required", "请输入账号密码确认注销")
                    ph = self._hash_password(pw, u["pw_salt"])
                    if not hmac.compare_digest(ph, u["pw_hash"]):
                        return self.err(401, "bad_credentials", "密码不正确")
                c.execute("DELETE FROM device_bindings WHERE user_id=?", (a["user_id"],))
                c.execute("UPDATE users SET deleted=1, pw_hash='', pw_salt='', phone=NULL, username=? WHERE id=?",
                          ("del_" + a["user_id"] + "_" + secrets.token_hex(3), a["user_id"]))
                c.execute("DELETE FROM sessions WHERE user_id=?", (a["user_id"],))
                c.execute("DELETE FROM sync_data WHERE user_id=?", (a["user_id"],))
                c.commit()
        finally:
            c.close()
        return self.send_json(200, {"ok": True})

    # ---------- 云同步 ----------
    def h_sync_put(self):
        a = self.auth_user_only()
        if not a:
            return
        raw = self.read_body()
        if len(raw) > SYNC_MAX_BYTES:
            return self.err(413, "too_large", "同步数据过大（上限 2MB），请精简后再试")
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
            data = body.get("data") if isinstance(body, dict) else None
            if data is None:
                return self.err(400, "bad_request", "缺少同步数据")
            clean = sanitize_sync_obj(data)
            payload = json.dumps(clean, ensure_ascii=False)
            if len(payload.encode("utf-8")) > SYNC_MAX_BYTES:
                return self.err(413, "too_large", "同步数据过大（上限 2MB），请精简后再试")
        except Exception:
            return self.err(400, "bad_request", "同步数据格式不正确")
        ts = now_ms()
        c = db_conn()
        try:
            c.execute("INSERT INTO sync_data(user_id, payload, updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at",
                      (a["user_id"], payload, ts))
            c.commit()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "updatedAt": ts})

    # ---------- 遥测 / 反馈 ----------
    def h_telemetry(self):
        auth = self.auth_any()
        # 遥测允许无令牌（例如崩溃发生在初始化阶段），但按 IP 严格限流
        ip = client_ip(self)
        ih = ip_hash(ip)
        with MINUTE_LOCK:
            key = "tel:" + ih
            arr = MINUTE_BUCKETS.get(key) or []
            now = time.time()
            arr = [t for t in arr if now - t < 60]
            if len(arr) >= 40:
                return self.send_json(200, {"ok": True, "dropped": True})
            arr.append(now)
            MINUTE_BUCKETS[key] = arr
        try:
            body = self.read_json()
        except ValueError:
            return self.err(400, "bad_request", "事件格式不正确")
        events = body.get("events") if isinstance(body, dict) and isinstance(body.get("events"), list) else [body]
        events = events[:20]
        c = db_conn()
        try:
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                kind = str(ev.get("type") or "event")[:24]
                name = str(ev.get("name") or "unknown")[:80]
                detail = ev.get("detail")
                if not isinstance(detail, str):
                    try:
                        detail = json.dumps(detail, ensure_ascii=False)
                    except Exception:
                        detail = str(detail)
                detail = detail[:600]
                version = str(ev.get("version") or body.get("version") or "")[:24]
                platform = str(ev.get("platform") or body.get("platform") or "")[:32]
                c.execute("INSERT INTO events(kind, name, detail, version, platform, ip_hash, created_at) VALUES(?,?,?,?,?,?,?)",
                          (kind, name, detail, version, platform, ih, now_ms()))
            c.commit()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "received": len(events)})

    def h_feedback(self):
        auth = self.auth_any()
        if not auth:
            return self.err(401, "unauthorized", "请先完成设备初始化")
        body = self.read_json()
        text = str(body.get("text") or "").strip()
        contact = str(body.get("contact") or "").strip()[:120]
        category = str(body.get("category") or "feedback").strip()[:32]
        if len(text) < 2:
            return self.err(400, "bad_request", "请填写反馈内容")
        if len(text) > 2000:
            return self.err(400, "too_long", "反馈内容请控制在 2000 字以内")
        c = db_conn()
        try:
            cur = c.execute("INSERT INTO feedback(user_id, category, text, contact, ip_hash, created_at) VALUES(?,?,?,?,?,?)",
                            (auth.get("user_id") or "", category, text, contact, ip_hash(client_ip(self)), now_ms()))
            c.commit()
            fid = cur.lastrowid
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "id": fid})

    # ---------- 管理后台 ----------
    def admin_ok(self):
        if not ADMIN_TOKEN:
            return False
        t = self.headers.get("X-Admin-Token") or self.bearer_token()
        return bool(t) and hmac.compare_digest(t, ADMIN_TOKEN)

    def admin_stats(self):
        if not ADMIN_TOKEN:
            return self.err(404, "not_found", "接口不存在")
        if not self.admin_ok():
            return self.err(401, "unauthorized", "无权限")
        day = today_cn()
        c = db_conn()
        try:
            users = c.execute("SELECT COUNT(*) AS n FROM users WHERE deleted=0").fetchone()["n"]
            devices = c.execute("SELECT COUNT(*) AS n FROM devices").fetchone()["n"]
            today_dev = c.execute("SELECT COUNT(*) AS n FROM devices WHERE day=?", (day,)).fetchone()["n"]
            events = c.execute("SELECT kind, name, COUNT(*) AS n FROM events WHERE created_at>? GROUP BY kind, name ORDER BY n DESC LIMIT 20", (now_ms() - 86400 * 1000,)).fetchall()
            fb = c.execute("SELECT COUNT(*) AS n FROM feedback WHERE status='open'").fetchone()["n"]
            mod = c.execute("SELECT COUNT(*) AS n FROM moderation_hits WHERE created_at>?", (now_ms() - 86400 * 1000,)).fetchone()["n"]
            errs = c.execute("SELECT name, detail, version, platform, created_at FROM events WHERE kind IN ('error','crash') ORDER BY id DESC LIMIT 15").fetchall()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "version": VERSION, "today": day,
                                    "counts": {"users": users, "devices": devices, "todayActiveDevices": today_dev, "openFeedback": fb, "moderation24h": mod},
                                    "events24h": [{"kind": r["kind"], "name": r["name"], "count": r["n"]} for r in events],
                                    "recentErrors": [dict(r) for r in errs],
                                    "upstreamConfigured": bool(UPSTREAM_KEY)})

    def admin_feedback(self, parsed):
        q = parse_qs(parsed.query)
        try:
            limit = max(1, min(100, int((q.get("limit") or ["20"])[0])))
        except Exception:
            limit = 20
        c = db_conn()
        try:
            rows = c.execute("SELECT id, category, text, contact, status, created_at FROM feedback ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        finally:
            c.close()
        return self.send_json(200, {"ok": True, "items": [dict(r) for r in rows]})

    def log_exception(self):
        try:
            sys.stderr.write("[gateway] ERROR %s\n" % traceback.format_exc(limit=3))
        except Exception:
            pass


def MAX_SAFE_MAX(arr):
    return max(arr) if arr else 0


def main():
    restore_db_from_github()
    init_db()
    if not UPSTREAM_KEY:
        sys.stderr.write("[gateway] WARNING: ZHIPU_API_KEY 未设置，模型代理将返回 503\n")
    if not ADMIN_TOKEN:
        sys.stderr.write("[gateway] WARNING: ADMIN_TOKEN 未设置，管理统计接口关闭\n")
    srv = ThreadingHTTPServer((HOST, PORT), GatewayHandler)
    srv.daemon_threads = True
    sys.stderr.write("[gateway] SeekOne Gateway v%s listening on http://%s:%s (db=%s)\n" % (VERSION, HOST, PORT, DB_PATH))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()

# ================= Vercel Serverless 入口 =================
_boot_lock = threading.Lock()
_boot_done = False

def _vercel_boot():
    global _boot_done
    if _boot_done:
        return
    with _boot_lock:
        if _boot_done:
            return
        try:
            restore_db_from_github()
        except Exception as e:
            sys.stderr.write("[gateway] boot restore error: %s\n" % e)
        init_db()
        _boot_done = True


class handler(GatewayHandler):
    def do_GET(self):
        _vercel_boot()
        return super().do_GET()

    def do_POST(self):
        _vercel_boot()
        return super().do_POST()

    def do_PUT(self):
        _vercel_boot()
        return super().do_PUT()

    def do_DELETE(self):
        _vercel_boot()
        return super().do_DELETE()

    def do_OPTIONS(self):
        _vercel_boot()
        return super().do_OPTIONS()
