#!/usr/bin/env python3
"""Quantum Bridge — защищённый мост между чатом Quantum Skynet и вашим компьютером (Приказ 201). Только стандартная библиотека Python 3.8+.

Как это работает
  • Мост сам подключается к порталу (исходящий HTTPS) — на вашем компьютере не открывается ни одного входящего порта.
  • Первый запуск: выбрать изолированную рабочую папку (по умолчанию Quantum_Workspace рядом с этим файлом) и ввести одноразовый
    6-значный код из окна «Подключить мой компьютер» на портале. Ключ моста хранится только в bridge_config.json рядом с файлом.
  • Чат может: читать / создавать / править файлы и папки СТРОГО внутри рабочей папки, запускать безопасные команды терминала и
    загружать файлы на ВАШ сервер по SSH (scp). Данные SSH (адрес, логин, путь к ключу) хранятся только в bridge_config.json и на
    сервер Quantum Skynet не отправляются — порталу известно лишь короткое имя цели («myserver»).
  • Каждая команда терминала, перезапись существующего файла и загрузка по SSH выполняются только после кнопки «✅ Выполнить» в чате.

Три предохранителя (проверяются ЗДЕСЬ, на вашем компьютере, независимо от сервера)
  1. Изоляция папки: os.path.realpath — ничего вне рабочей папки («..», другие диски, системные папки C:\\Windows, C:\\Program Files,
     C:\\Users, реестр, устройства, камера, микрофон) -> 403 Forbidden.
  2. Белый список команд: python, pip, node, npm, git, dir, ls, mkdir, type, cat, echo, scp, ssh, curl, pytest; стоп-слова
     format, diskpart, reg, regedit, netsh, shutdown, del /s, rm -rf /, powershell -enc — отказ всегда. Конвейеры «|», «;»,
     перенаправления «> <», подстановки «$( )» и `…` запрещены; цепочка — только через «&&», каждое звено проверяется.
  3. Аварийная остановка: Ctrl+C или закрытие окна сразу отзывают ключ моста на портале (кнопка «🛑 Остановить мост» в чате — то же).

Запуск:  python quantum_bridge.py            (Windows: start_bridge.bat, Linux / macOS: ./start_bridge.sh)
         python quantum_bridge.py --add-ssh  — добавить свой сервер для загрузки файлов (ключ SSH, без пароля)
         python skynet_bridge.py --token qsbr_…  — подключение личным токеном из окна «🖥 Мой PC-мост» (Приказ 220)
         python skynet_bridge.py --no-update  — не обновляться автоматически при запуске (Приказ 221: по умолчанию — обновляется)
         python quantum_bridge.py --reset    — забыть ключ моста (следующий запуск попросит новый код)
"""
from __future__ import annotations

import base64
import hashlib
import json
import ntpath
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

VERSION = "1.3.0"
UA = "QuantumBridge/" + VERSION
HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "bridge_config.json")
DEFAULT_URL = "https://quantum-skynet.org"
OWNER_ROOT = "D:\\Quantum_Skynet"
OWNER_WORKSPACE = "D:\\Quantum_Skynet\\Workspace"
IS_WIN = os.name == "nt"

MAX_READ = 256 * 1024
MAX_WRITE = 1024 * 1024
MAX_OUT = 64 * 1024
MAX_LIST = 500
RUN_TIMEOUT = 120

ALLOWED = ("python", "pip", "node", "npm", "git", "dir", "ls", "mkdir", "type", "cat", "echo", "scp", "ssh", "curl", "pytest",
           "g++", "gcc", "clang++", "clang", "cmake", "make", "bash", "sh", "powershell", "pwsh")   # Приказ 220: C++ и скрипты в папке
ALIASES = {"python3": "python", "py": "python", "pip3": "pip", "c++": "g++", "cc": "gcc", "mingw32-make": "make"}
SCRIPT_RUNNERS = ("bash", "sh", "powershell", "pwsh")
PS_FLAGS = ("-noprofile", "-nologo", "-noninteractive", "-executionpolicy", "bypass", "remotesigned", "-file")
LOCAL_PROG = re.compile(r"^\.[\\/](?!.*\.\.)[\w.\\/-]{1,200}$")      # ./app, .\build\app.exe — программа, собранная в рабочей папке
STOP_WORDS = [
    (r"(?<![\w.-])format(\.com)?(?![\w-])", "format"),
    (r"(?<![\w.-])diskpart(?![\w-])", "diskpart"),
    (r"(?<![\w.-])regedit(?![\w-])", "regedit"),
    (r"(?<![\w.-])reg(\.exe)?(?![\w-])", "reg"),
    (r"(?<![\w.-])netsh(?![\w-])", "netsh"),
    (r"(?<![\w.-])shutdown(?![\w-])", "shutdown"),
    (r"(?<![\w.-])del\s+(?:/[a-z]\s+)*/s\b", "del /s"),
    (r"(?<![\w.-])rm\s+(?:-[a-z]*\s+)*-[a-z]*[rf][a-z]*\s+(?:-[a-z]*\s+)*/(?:\s|\*|$)", "rm -rf /"),
    (r"(?<![\w.-])(powershell|pwsh)(\.exe)?\b.*\s-e(nc(odedcommand)?)?\b", "powershell -enc"),
]
# Реестр, устройства, камера/микрофон, сетевые (UNC) пути, системные каталоги
FORBIDDEN_PATH = re.compile(r"(?i)^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)[:\\/]|^\\\\[.?]\\|^\\\\|^//|^/(dev|proc|sys|etc|boot|root|bin|sbin|usr|var|private)(/|$)"
                            r"|(^|[\\/])(con|prn|aux|nul|com\d|lpt\d)(\.[^\\/]*)?$|(^|[\\/])(webcam|camera|microphone|video\d+|snd)([\\/]|$)")
WIN_SYSTEM = re.compile(r"(?i)^[a-z]:\\(windows|program files|program files \(x86\)|programdata|system volume information|\$recycle\.bin|recovery|boot)(\\|$)")
POSIX_SYSTEM = ("/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var", "/opt",
                "/tmp", "/home", "/Users", "/System", "/Library", "/Applications", "/private")


class Forbidden(Exception):
    """403 Forbidden — действие вне правил моста (выход из рабочей папки, диск C:, запрещённая команда)."""

    status = 403

    def __init__(self, why: str):
        super().__init__("403 Forbidden: " + why)
        self.why = why


# ============================================================================== Предохранитель 1: изоляция папки и запрет C:
def _drive(p: str) -> str:
    m = re.match(r"^([A-Za-z]):", p or "")
    return m.group(1).lower() if m else ""


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p))


def _inside(path: str, root: str) -> bool:
    a, b = _norm(path), _norm(root)
    try:
        return os.path.commonpath([a, b]) == b
    except ValueError:                                    # разные диски
        return False


def workspace_ok(ws: str, role: str = "user") -> Optional[str]:
    """Можно ли сделать папку рабочей: не корень диска, не системные и не корни домашних папок; владелец — только D:\\Quantum_Skynet."""
    w = (ws or "").strip()
    if not w:
        return "не выбрана рабочая папка"
    if re.match(r"^[A-Za-z]:", w) or IS_WIN:
        n = ntpath.normpath(w.replace("/", "\\"))
        low = n.lower()
        if not re.match(r"^[a-z]:\\", low):
            return "укажите полный путь к папке (например D:\\Projects\\Quantum_Workspace)"
        if role == "admin":
            if not (low == OWNER_ROOT.lower() or low.startswith(OWNER_ROOT.lower() + "\\")):
                return "владелец: рабочая папка моста — только внутри D:\\Quantum_Skynet"
        if low[:2] == "c:":
            parts = low.split("\\")
            if len(parts) <= 2 or WIN_SYSTEM.match(low + "\\") or parts[1] != "users" or len(parts) <= 3 \
                    or parts[2] in ("public", "default", "all users", "default user") or "appdata" in parts:
                return "диск C: — системная область (C:\\Windows, C:\\Program Files, C:\\Users, AppData); выберите отдельную папку проекта"
        if re.fullmatch(r"[a-z]:\\?", low) or WIN_SYSTEM.match(low + "\\"):
            return "корень диска и системные папки нельзя сделать рабочей папкой"
        return None
    n = os.path.normpath(w)
    if not n.startswith("/"):
        return "укажите полный путь к папке"
    if role == "admin":
        return "владелец: рабочая папка моста — только внутри D:\\Quantum_Skynet"
    home = os.path.expanduser("~")
    if n in POSIX_SYSTEM or n == home or n.count("/") < 2 or re.match(r"^/(etc|usr|bin|sbin|proc|sys|dev|boot|root|var|lib|private|System|Library)(/|$)", n):
        return "корень, домашняя папка и системные каталоги нельзя сделать рабочей папкой"
    return None


def guard_path(ws: str, rel: Any) -> str:
    """Путь из чата -> абсолютный путь ВНУТРИ рабочей папки, иначе Forbidden(403). Сначала лексические проверки (диск C: и системные
    области не трогаются даже для realpath), затем realpath — ссылки (symlink / junction) за пределы папки тоже отсекаются."""
    raw = str(rel if rel is not None else "").strip().replace("\x00", "")
    raw = raw or "."
    if len(raw) > 400:
        raise Forbidden("слишком длинный путь")
    if FORBIDDEN_PATH.search(raw.replace("/", "\\") if IS_WIN else raw) or FORBIDDEN_PATH.search(raw):
        raise Forbidden("реестр, устройства, камера, микрофон и сетевые пути недоступны мосту")
    if _drive(raw) == "c" or re.search(r"(?i)(^|[\s\"'=])c:", raw):
        raise Forbidden("диск C: недоступен мосту (C:\\Windows, C:\\Program Files, C:\\Users)")
    if re.search(r"(^|[\\/])\.\.([\\/]|$)", raw):
        raise Forbidden("переход выше рабочей папки (..) запрещён")
    if raw.startswith("~") or "$" in raw or "%" in raw:
        raise Forbidden("переменные окружения и домашняя папка недоступны мосту")
    cand = raw if (os.path.isabs(raw) or _drive(raw)) else os.path.join(ws, raw)
    cand = os.path.normpath(cand)
    if not _inside(cand, ws):
        raise Forbidden("путь вне рабочей папки")
    real, real_ws = os.path.realpath(cand), os.path.realpath(ws)
    if not _inside(real, real_ws) or _drive(real) == "c" and _drive(real_ws) != "c":
        raise Forbidden("ссылка ведёт за пределы рабочей папки")
    return real


def rel_of(ws: str, p: str) -> str:
    r = os.path.relpath(p, os.path.realpath(ws))
    return "." if r == "." else r.replace("\\", "/")


# ============================================================================== Предохранитель 2: белый список команд
def _tokens(seg: str) -> List[str]:
    return re.findall(r'"[^"]*"|\'[^\']*\'|\S+', seg)


def _check_script(prog: str, args: List[str]) -> None:
    """bash / sh — только «bash script.sh [аргументы]»; powershell / pwsh — только «-File script.ps1» (без -Command, -c, -enc)."""
    vals = [a.strip("\"'") for a in args]
    if prog in ("bash", "sh"):
        if not vals or vals[0].startswith("-") or not re.search(r"(?i)\.sh$", vals[0]):
            raise Forbidden(f"{prog}: разрешён только запуск скрипта .sh из рабочей папки (без -c)")
        return
    if "-file" not in [v.lower() for v in vals]:
        raise Forbidden(f"{prog}: разрешён только «{prog} -NoProfile -ExecutionPolicy Bypass -File script.ps1»")
    i = [v.lower() for v in vals].index("-file")
    if any(v.lower() not in PS_FLAGS for v in vals[:i]) or i + 1 >= len(vals) or not re.search(r"(?i)\.ps1$", vals[i + 1]):
        raise Forbidden(f"{prog}: разрешён только запуск скрипта .ps1 из рабочей папки (-Command / -EncodedCommand запрещены)")


def check_command(cmd: str, ws: str = "", win: Optional[bool] = None) -> List[str]:
    """Команда -> список звеньев (по «&&»), если всё разрешено; иначе Forbidden(403)."""
    win = IS_WIN if win is None else win
    c = str(cmd or "").strip()
    if not c:
        raise Forbidden("пустая команда")
    if len(c) > 2000 or "\x00" in c or "\n" in c or "\r" in c:
        raise Forbidden("команда длиннее 2000 символов или в несколько строк")
    for rx, word in STOP_WORDS:
        if re.search(rx, c, re.I):
            raise Forbidden(f"стоп-слово «{word}» запрещено всегда")
    if re.search(r"`|\$\(|\$\{|[<>^]|%[A-Za-z_][\w()]*%|![A-Za-z_]\w*!", c):
        raise Forbidden("перенаправления, подстановки и переменные оболочки запрещены")
    if re.search(r"(?<!&)&(?!&)|;|\|", c):
        raise Forbidden("конвейеры «|» и «;» запрещены — цепочка только через «&&»")
    segs = [s.strip() for s in c.split("&&")]
    if any(not s for s in segs):
        raise Forbidden("пустое звено цепочки")
    for s in segs:
        toks = _tokens(s)
        prog = toks[0].strip("\"'").lower()
        prog = re.sub(r"\.(exe|cmd|bat|com)$", "", prog)
        if prog in ALIASES:
            prog = ALIASES[prog]
        if LOCAL_PROG.match(toks[0].strip("\"'")):
            prog = "./"                                        # своя программа из рабочей папки (путь проверяется ниже)
        elif prog in SCRIPT_RUNNERS:
            _check_script(prog, toks[1:])
        if prog != "./" and prog not in ALLOWED:
            raise Forbidden(f"команда «{toks[0][:40]}» не входит в белый список ({', '.join(ALLOWED)})")
        for t in toks[1:]:
            v = t.strip("\"'")
            if not v or re.match(r"(?i)^(https?|ssh|git)://", v) or re.match(r"^[\w.-]+@[\w.-]+:", v) or re.match(r"^[\w.-]+:[^\\]", v) and not _drive(v):
                continue                                      # URL и удалённые цели scp / ssh / git
            if re.search(r"(?i)(^|[=\s])c:", v) or _drive(v) == "c":
                raise Forbidden("диск C: недоступен мосту")
            if re.search(r"(^|[\\/=])\.\.([\\/]|$)", v):
                raise Forbidden("переход выше рабочей папки (..) запрещён")
            if v.startswith("~") or FORBIDDEN_PATH.search(v):
                raise Forbidden("путь вне рабочей папки")
            if _drive(v) or (not win and v.startswith("/")) or v.startswith("\\\\"):
                p = v.split("=", 1)[-1]
                if not ws or not _inside(os.path.normpath(p), ws):
                    raise Forbidden(f"путь вне рабочей папки: {v[:80]}")
        if prog in ("ssh",) and len([t for t in toks[1:] if not t.startswith("-")]) > 1:
            pass                                                # удалённая команда ssh — тоже прошла стоп-слова выше
    return segs


def shell_argv(cmd: str, win: Optional[bool] = None) -> Any:
    win = IS_WIN if win is None else win
    if win:
        return 'cmd.exe /d /s /c "' + cmd + '"'
    return ["/bin/bash", "--noprofile", "--norc", "-c", cmd]


def child_env(role: str = "user", ws: str = "") -> Dict[str, str]:
    """Окружение команды. Владелец (role=admin): из PATH убраны все каталоги диска C:, первым — D:\\Quantum_Skynet\\venv\\Scripts
    (никакие программы с C: мост владельца не запускает — кроме самой оболочки ОС)."""
    env = dict(os.environ)
    if role == "admin" and IS_WIN:
        keep = [p for p in env.get("PATH", "").split(";") if p and _drive(p) not in ("c", "")]
        venv = OWNER_ROOT + "\\venv\\Scripts"
        env["PATH"] = ";".join([venv] + [p for p in keep if _norm(p) != _norm(venv)])
        for k in ("PYTHONHOME", "PYTHONPATH", "PYTHONSTARTUP"):
            env.pop(k, None)
        env["PYTHONIOENCODING"] = "utf-8"
    return env


def _limit(b: bytes, n: int = MAX_OUT) -> str:
    t = (b or b"").decode("utf-8", "replace")
    return t if len(t) <= n else t[:n] + f"\n… [обрезано: {len(t) - n} символов]"


def mask_secrets(t: str) -> str:
    return re.sub(r"(?i)(qsk_|qsbr_|qsb_|sk-|gsk_|AIza|ghp_|github_pat_|xox[bp]-)[A-Za-z0-9_\-]{12,}", lambda m: m.group(1) + "…[скрыто]", t or "")


# ============================================================================== Исполнение заданий
def execute(job: Dict[str, Any], ws: str, cfg: Optional[Dict[str, Any]] = None, run: Callable[..., Any] = subprocess.run) -> Dict[str, Any]:
    """Одно задание из чата. Ответ всегда dict: ok, code (200 / 403 / 400 / 500), данные или error."""
    op = str(job.get("op") or "")
    approved = bool(job.get("approved"))
    t0 = time.time()
    try:
        if op == "list":
            p = guard_path(ws, job.get("path"))
            if not os.path.isdir(p):
                return {"ok": False, "code": 404, "error": "папка не найдена"}
            items = []
            for name in sorted(os.listdir(p))[:MAX_LIST]:
                fp = os.path.join(p, name)
                try:
                    st = os.stat(fp)
                except OSError:
                    continue
                items.append({"name": name, "dir": os.path.isdir(fp), "size": 0 if os.path.isdir(fp) else st.st_size})
            return {"ok": True, "code": 200, "path": rel_of(ws, p), "items": items}
        if op == "read":
            p = guard_path(ws, job.get("path"))
            if not os.path.isfile(p):
                return {"ok": False, "code": 404, "error": "файл не найден"}
            with open(p, "rb") as f:
                data = f.read(MAX_READ + 1)
            if b"\x00" in data[:4096]:
                return {"ok": False, "code": 415, "error": "двоичный файл — мост читает только текст"}
            return {"ok": True, "code": 200, "path": rel_of(ws, p), "text": mask_secrets(data[:MAX_READ].decode("utf-8", "replace")),
                    "truncated": len(data) > MAX_READ}
        if op == "mkdir":
            p = guard_path(ws, job.get("path"))
            os.makedirs(p, exist_ok=True)
            return {"ok": True, "code": 200, "path": rel_of(ws, p)}
        if op == "write":
            p = guard_path(ws, job.get("path"))
            content = str(job.get("content") if job.get("content") is not None else "")
            if len(content.encode("utf-8")) > MAX_WRITE:
                return {"ok": False, "code": 413, "error": "файл больше 1 МБ"}
            if os.path.isdir(p):
                return {"ok": False, "code": 400, "error": "по этому пути — папка"}
            if os.path.exists(p) and not approved:
                return {"ok": False, "code": 409, "needs_approval": True, "exists": True, "size": os.path.getsize(p),
                        "error": "файл существует — перезапись только после «✅ Выполнить»"}
            os.makedirs(os.path.dirname(p) or ws, exist_ok=True)
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(content)
            return {"ok": True, "code": 200, "path": rel_of(ws, p), "bytes": len(content.encode("utf-8"))}
        if op == "run":
            if not approved:
                return {"ok": False, "code": 403, "error": "403 Forbidden: команда без «✅ Выполнить» не запускается"}
            cmd = str(job.get("cmd") or "")
            check_command(cmd, ws)
            kw: Dict[str, Any] = {"cwd": os.path.realpath(ws), "capture_output": True, "timeout": RUN_TIMEOUT, "stdin": subprocess.DEVNULL,
                                  "env": child_env(str((cfg or {}).get("role") or "user"), ws)}
            if IS_WIN:
                kw["creationflags"] = 0x08000000                # CREATE_NO_WINDOW
            try:
                pr = run(shell_argv(cmd), **kw)
            except subprocess.TimeoutExpired:
                return {"ok": False, "code": 504, "error": f"превышено время ({RUN_TIMEOUT} с)", "ms": round((time.time() - t0) * 1000)}
            return {"ok": pr.returncode == 0, "code": 200, "exit": pr.returncode, "stdout": mask_secrets(_limit(pr.stdout)),
                    "stderr": mask_secrets(_limit(pr.stderr, 16000)), "ms": round((time.time() - t0) * 1000)}
        if op == "upload":
            if not approved:
                return {"ok": False, "code": 403, "error": "403 Forbidden: загрузка без «✅ Выполнить» не выполняется"}
            p = guard_path(ws, job.get("path"))
            if not os.path.isfile(p):
                return {"ok": False, "code": 404, "error": "файл не найден"}
            targets = (cfg or {}).get("ssh_targets") or {}
            alias = str(job.get("target") or "")
            t = targets.get(alias)
            if not isinstance(t, dict) or not t.get("host") or not t.get("user"):
                return {"ok": False, "code": 400, "error": f"цель SSH «{alias}» не настроена: python quantum_bridge.py --add-ssh"}
            remote = str(job.get("remote") or "").strip() or "."
            if re.search(r"[;&|`$<>\s'\"]", remote) or ".." in remote.split("/"):
                raise Forbidden("недопустимый путь на сервере")
            if not re.match(r"^[\w.-]+$", str(t["host"])) or not re.match(r"^[a-z_][\w.-]*$", str(t["user"]), re.I):
                return {"ok": False, "code": 400, "error": "неверный адрес или логин сервера в bridge_config.json"}
            argv = ["scp", "-B", "-q", "-P", str(int(t.get("port") or 22)), "-o", "StrictHostKeyChecking=accept-new",
                    "-o", "UserKnownHostsFile=" + os.path.join(HERE, "bridge_known_hosts")]
            if t.get("key"):
                argv += ["-i", str(t["key"])]
            argv += [p, f"{t['user']}@{t['host']}:{remote}"]
            kw = {"capture_output": True, "timeout": 300, "stdin": subprocess.DEVNULL, "env": child_env(str((cfg or {}).get("role") or "user"), ws)}
            if IS_WIN:
                kw["creationflags"] = 0x08000000
            try:
                pr = run(argv, **kw)
            except subprocess.TimeoutExpired:
                return {"ok": False, "code": 504, "error": "превышено время загрузки (300 с)"}
            except OSError:
                return {"ok": False, "code": 500, "error": "scp не найден (установите OpenSSH-клиент)"}
            return {"ok": pr.returncode == 0, "code": 200, "exit": pr.returncode, "target": alias, "remote": remote,
                    "stderr": mask_secrets(_limit(pr.stderr, 4000)), "ms": round((time.time() - t0) * 1000)}
        return {"ok": False, "code": 400, "error": f"неизвестная операция «{op[:20]}»"}
    except Forbidden as exc:
        return {"ok": False, "code": 403, "error": str(exc)}
    except OSError as exc:
        return {"ok": False, "code": 500, "error": f"ошибка файловой системы: {exc.__class__.__name__}"}


# ============================================================================== Связь с порталом
def load_cfg() -> Dict[str, Any]:
    try:
        with open(CONFIG, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cfg(cfg: Dict[str, Any]) -> None:
    tmp = CONFIG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG)
    try:
        os.chmod(CONFIG, 0o600)
    except OSError:
        pass


class Bridge:
    def __init__(self, url: str, ws: str, cfg: Dict[str, Any], post: Optional[Callable[[str, Dict[str, Any], str], Dict[str, Any]]] = None):
        self.url, self.ws, self.cfg = url.rstrip("/"), ws, cfg
        self.token = str(cfg.get("token") or "")
        self.role = str(cfg.get("role") or "user")
        self.post = post or self._post
        self.stopping = False

    def _post(self, path: str, body: Dict[str, Any], token: str = "") -> Dict[str, Any]:
        h = {"Content-Type": "application/json", "X-QS": "1", "User-Agent": UA}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode("utf-8"), method="POST", headers=h)
        with urllib.request.urlopen(req, timeout=40) as r:
            return json.loads(r.read().decode("utf-8"))

    def info(self) -> Dict[str, Any]:
        return {"name": socket.gethostname()[:40], "os": platform.system()[:20], "shell": "cmd" if IS_WIN else "bash",
                "workspace": self.ws, "v": VERSION, "agent_version": VERSION, "ssh_targets": sorted((self.cfg.get("ssh_targets") or {}).keys())[:20]}

    def hello(self, token: str) -> Dict[str, Any]:
        """Приказ 220: личный токен из окна «🖥 Мой PC-мост» (вместо 6-значного кода) — сообщаем ПК, ОС и рабочую папку."""
        r = self.post("/api/bridge/agent/hello", self.info(), token)
        self.token, self.role = token, r.get("role", "user")
        return r

    def link(self, code: str) -> Dict[str, Any]:
        r = self.post("/api/bridge/link", {"code": code, **self.info()}, "")
        self.token, self.role = r["token"], r.get("role", "user")
        return r

    def step(self) -> int:
        r = self.post("/api/bridge/agent/poll", {"ssh_targets": self.info()["ssh_targets"]}, self.token)
        if r.get("revoked"):
            raise PermissionError("revoked")
        n = 0
        for job in r.get("jobs") or []:
            res = execute(job, self.ws, self.cfg)
            self.post("/api/bridge/agent/result", {"id": job.get("id"), "result": res}, self.token)
            n += 1
        return n

    def bye(self) -> None:
        """Аварийная остановка: отозвать ключ на портале и забыть его локально."""
        if self.token:
            try:
                self.post("/api/bridge/agent/bye", {}, self.token)
            except Exception:  # noqa: BLE001 — портал недоступен: ключ всё равно забываем
                pass
        self.token = ""
        self.cfg.pop("token", None)
        save_cfg(self.cfg)


# ==================================================================================================== Приказ 221: автообновление
# При каждом запуске агент молча (без вопросов) сверяет свою версию с порталом. Новая версия -> скачивание во временный файл
# <скрипт>.tmp -> проверка SHA-256 -> копия прежнего скрипта <скрипт>.bak -> атомарная замена ТОЛЬКО файла скрипта (os.replace) ->
# перезапуск с теми же аргументами. Рабочая папка, bridge_config.json, ключи и файлы пользователя не читаются и не меняются никогда.
# Нет сети / ошибка / неверная сумма -> работа продолжается на текущей версии. Отключить: --no-update или QS_BRIDGE_AUTOUPDATE=0.
# Приказ 222: новая версия ставится, только если она НОВЕЕ текущей (без отката на старые) и подписана ключом владельца (Ed25519).
UPDATE_TIMEOUT = 5
UPDATED_ENV = "QS_BRIDGE_UPDATED"


# ---- Приказ 222: подпись владельца. Скрипт принимается, только если подпись Ed25519 (RFC 8032) его байтов сделана закрытым
# ключом владельца, который хранится только на его ПК (не на сервере). Открытый ключ — ниже; при взломе сервера подменённый
# скрипт без подписи не установится. Проверка — чистый Python, без сторонних пакетов.
SIGN_PUBKEY = "c79c9647b1c71393891e9e86b0fb5c20aa1856ff9fc6e358ec2a2d2341ae9e22"
_EP = 2 ** 255 - 19
_EQ = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, _EP - 2, _EP) % _EP
_EI = pow(2, (_EP - 1) // 4, _EP)


def _ed_x(y: int, sign: int) -> Optional[int]:
    if y >= _EP:
        return None
    x2 = (y * y - 1) * pow(_ED * y * y + 1, _EP - 2, _EP) % _EP
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_EP + 3) // 8, _EP)
    if (x * x - x2) % _EP:
        x = x * _EI % _EP
    if (x * x - x2) % _EP:
        return None
    return _EP - x if (x & 1) != sign else x


def _ed_add(a: Any, b: Any) -> Any:
    A = (a[1] - a[0]) * (b[1] - b[0]) % _EP
    B = (a[1] + a[0]) * (b[1] + b[0]) % _EP
    C = 2 * a[3] * b[3] * _ED % _EP
    D = 2 * a[2] * b[2] % _EP
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _EP, G * H % _EP, F * G % _EP, E * H % _EP)


def _ed_mul(s: int, pt: Any) -> Any:
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return q


def _ed_point(b: bytes) -> Any:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _EP)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    """Проверка подписи Ed25519 (RFC 8032)."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    gy = 4 * pow(5, _EP - 2, _EP) % _EP
    g = (_ed_x(gy, 0), gy, 1, _ed_x(gy, 0) * gy % _EP)
    A, R = _ed_point(pub), _ed_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _EQ:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EQ
    left, right = _ed_mul(s, g), _ed_add(R, _ed_mul(h, A))
    return (left[0] * right[2] - right[0] * left[2]) % _EP == 0 and (left[1] * right[2] - right[1] * left[2]) % _EP == 0


def signed_by_owner(data: bytes, sig_b64: str) -> bool:
    try:
        sig = base64.b64decode(str(sig_b64 or "").strip(), validate=True)
    except (ValueError, TypeError):
        return False
    return ed25519_verify(bytes.fromhex(SIGN_PUBKEY), data, sig)


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def _http_get(url: str, timeout: float = UPDATE_TIMEOUT, limit: int = 4 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("too large")
    return data


def self_update(url: str, args: List[str], script: str = "", fetch: Optional[Callable[[str], bytes]] = None,
                restart: Optional[Callable[[str, List[str]], Any]] = None) -> str:
    """-> current | updated | offline | bad_sha | bad_sig | skipped | error. При «updated» вызывается restart(скрипт, аргументы)."""
    if "--no-update" in args or os.environ.get("QS_BRIDGE_AUTOUPDATE", "1") == "0" or os.environ.get(UPDATED_ENV):
        return "skipped"                                                  # после перезапуска — без повторной проверки (без петли)
    script = os.path.abspath(script or __file__)
    get = fetch or _http_get
    base = str(url or DEFAULT_URL).rstrip("/")
    if not re.match(r"^https?://[\w.-]+(:\d+)?$", base):
        return "skipped"
    try:
        meta = json.loads(get(base + "/api/bridge/agent/version").decode("utf-8"))
    except Exception:  # noqa: BLE001 — нет сети, портал недоступен, не JSON: тихо работаем на текущей версии
        return "offline"
    latest, digest = str(meta.get("version") or ""), str(meta.get("sha256") or "").lower()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){1,3}", latest) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return "error"
    if _vt(latest) <= _vt(VERSION):
        return "current"                                                  # та же или более старая — не откатываемся
    path = str(meta.get("download_url") or "/download/skynet_bridge.py")
    if not re.fullmatch(r"/download/[\w.-]+\.py", path):
        return "error"
    tmp, bak = script + ".tmp", script + ".bak"
    try:
        data = get(base + path)
        with open(tmp, "wb") as f:
            f.write(data)
        h = hashlib.sha256()
        with open(tmp, "rb") as f:
            h.update(f.read())
        if h.hexdigest() != digest:
            os.remove(tmp)
            return "bad_sha"
        if not signed_by_owner(data, str(meta.get("sig") or "")) or f'\nVERSION = "{latest}"\n'.encode() not in data:
            os.remove(tmp)                                                # нет подписи владельца / чужая / не та версия
            return "bad_sig"
        with open(script, "rb") as src, open(bak, "wb") as dst:          # копия прежней версии
            dst.write(src.read())
        os.replace(tmp, script)                                           # меняется только сам файл скрипта
    except Exception:  # noqa: BLE001 — диск / сеть: остаёмся на текущей версии
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return "error"
    print(f"⬆ Quantum Bridge обновлён: {VERSION} -> {latest} (копия прежней версии: {os.path.basename(bak)})", flush=True)
    (restart or _restart)(script, list(args))
    return "updated"


def _restart(script: str, args: List[str]) -> None:
    """Перезапуск новой версии с теми же аргументами (токен, --url и пр.); рабочая папка и ключ — в bridge_config.json, как были."""
    os.environ[UPDATED_ENV] = "1"
    argv = [sys.executable, script] + list(args)
    sys.stdout.flush()
    if IS_WIN:                                       # execv в Windows отрывает процесс от консоли — запускаем новую версию и ждём
        try:
            rc = subprocess.call(argv)
        except KeyboardInterrupt:
            rc = 0
        sys.exit(rc)
    os.execv(sys.executable, argv)


def _ask(prompt: str, default: str = "") -> str:
    try:
        v = input(prompt).strip()
    except EOFError:
        v = ""
    return v or default


def add_ssh(cfg: Dict[str, Any]) -> None:
    print("Новая цель SSH для загрузки файлов (данные остаются только в bridge_config.json на этом компьютере).")
    alias = re.sub(r"[^\w-]", "", _ask("Короткое имя (например myserver): "))[:30]
    host = _ask("Адрес сервера (IP или домен): ")
    user = _ask("Логин: ")
    port = _ask("Порт [22]: ", "22")
    key = _ask("Путь к приватному ключу SSH (пусто — ключ по умолчанию OpenSSH): ")
    if not alias or not re.match(r"^[\w.-]+$", host) or not re.match(r"^[a-z_][\w.-]*$", user, re.I):
        raise SystemExit("неверные данные — цель не добавлена")
    cfg.setdefault("ssh_targets", {})[alias] = {"host": host, "user": user, "port": int(port) if port.isdigit() else 22, "key": key}
    save_cfg(cfg)
    print(f"Цель «{alias}» сохранена. В чате: «загрузи app.py на {alias} в /home/{user}/app/»")


def main(argv: Optional[List[str]] = None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")      # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    cfg = load_cfg()
    if "--reset" in a:
        cfg.pop("token", None)
        save_cfg(cfg)
        print("Ключ моста забыт. Следующий запуск попросит новый 6-значный код.")
        return 0
    if "--add-ssh" in a:
        add_ssh(cfg)
        return 0
    url = (a[a.index("--url") + 1] if "--url" in a and a.index("--url") + 1 < len(a) else "") or cfg.get("url") or DEFAULT_URL
    self_update(url, a)                                               # Приказ 221: молча, без вопросов; нет сети — дальше
    print("=" * 64 + f"\n  Quantum Bridge {VERSION} — мост чата Quantum Skynet и этого компьютера\n" + "=" * 64)
    ws = str(cfg.get("workspace") or "")
    if not ws:
        owner_pc = IS_WIN and os.path.isdir(OWNER_ROOT) and _inside(HERE, OWNER_ROOT)
        default = OWNER_WORKSPACE if owner_pc else os.path.join(HERE, "Quantum_Workspace")
        ws = _ask(f"Рабочая папка (Enter — {default}): ", default)
    ws = os.path.abspath(ws)
    why = workspace_ok(ws, str(cfg.get("role") or "user"))
    if why:
        print("Отказ: " + why)
        cfg.pop("workspace", None)
        save_cfg(cfg)
        return 2
    os.makedirs(ws, exist_ok=True)
    cfg["workspace"], cfg["url"] = ws, url
    br = Bridge(url, ws, cfg)
    tok_arg = a[a.index("--token") + 1].strip() if "--token" in a and a.index("--token") + 1 < len(a) else ""
    if not br.token and not tok_arg and "--code" not in a:
        tok_arg = _ask("Личный токен из окна «🖥 Мой PC-мост» (qsbr_…; Enter — ввести 6-значный код): ")
    if not br.token and tok_arg:
        if not re.match(r"^qsbr_[\w-]{20,90}$", tok_arg):
            print("Неверный формат токена (ожидается qsbr_…).")
            return 2
        try:
            r = br.hello(tok_arg)
        except urllib.error.HTTPError as exc:
            print(f"Портал отклонил токен ({exc.code}). Сгенерируйте новый в окне «🖥 Мой PC-мост».")
            return 2
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"Нет связи с порталом: {exc.__class__.__name__}")
            return 2
        cfg.update({"token": br.token, "role": br.role, "bridge_id": r.get("bridge_id")})
        save_cfg(cfg)
    if not br.token:
        print("Откройте на портале «Подключить мой компьютер», нажмите «Получить код» и введите его здесь (действует 5 минут).")
        code = re.sub(r"\D", "", _ask("6-значный код: "))
        if len(code) != 6:
            print("Нужен 6-значный код.")
            return 2
        try:
            r = br.link(code)
        except urllib.error.HTTPError as exc:
            print(f"Портал отклонил код ({exc.code}). Получите новый код и запустите мост ещё раз.")
            return 2
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"Нет связи с порталом: {exc.__class__.__name__}")
            return 2
        why = workspace_ok(ws, br.role)
        if why:
            br.bye()
            print("Отказ: " + why)
            return 2
        cfg.update({"token": br.token, "role": br.role, "bridge_id": r.get("bridge_id")})
        save_cfg(cfg)
    print(f"🟢 Мост подключён: {url}\n   Рабочая папка: {ws}\n   Ctrl+C или закрытие окна — 🛑 немедленная остановка моста.\n")

    def stop(*_a: Any) -> None:
        if not br.stopping:
            br.stopping = True
            br.bye()
            print("\n🛑 Мост остановлен: ключ отозван на портале. Для нового подключения нужен новый код.")
        raise SystemExit(0)
    signal.signal(signal.SIGINT, stop)
    for s in ("SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, s):
            try:
                signal.signal(getattr(signal, s), stop)
            except (ValueError, OSError):
                pass
    if IS_WIN:
        try:                                                          # закрытие окна консоли (крестик)
            import ctypes
            handler_t = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

            def _on_close(ev: int) -> bool:
                if ev in (2, 5, 6) and not br.stopping:              # CTRL_CLOSE / LOGOFF / SHUTDOWN
                    br.stopping = True
                    br.bye()
                return False
            br._win_handler = handler_t(_on_close)                    # type: ignore[attr-defined]
            ctypes.windll.kernel32.SetConsoleCtrlHandler(br._win_handler, True)   # type: ignore[attr-defined]
        except (AttributeError, OSError):
            pass
    idle = 0
    while True:
        try:
            n = br.step()
            idle = 0 if n else min(idle + 1, 10)
        except PermissionError:
            cfg.pop("token", None)
            save_cfg(cfg)
            print("🛑 Мост отключён на портале («Остановить мост»). Для нового подключения нужен новый код.")
            return 0
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                cfg.pop("token", None)
                save_cfg(cfg)
                print("🛑 Ключ моста отозван порталом. Для нового подключения нужен новый код.")
                return 0
            time.sleep(5)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"нет связи с порталом: {exc.__class__.__name__} — повтор через 10 с", flush=True)
            time.sleep(10)
        time.sleep(1.0 if idle < 5 else 2.5)


if __name__ == "__main__":
    sys.exit(main())
