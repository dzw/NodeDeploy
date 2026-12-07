#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Argo + TUIC 部署主程序（Python 版，仅使用标准库）。

参数优先级：token 文件 > 环境变量 > 默认值。
低内存环境按 6 级自适应分配 GOMEMLIMIT / GOGC / GOMAXPROCS。
"""

import base64
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict

BASE_DIR = Path(__file__).resolve().parent


# =================== Argo + TUIC 变量设置区域 开始 =======================

def _load_token_config(path):
    result = {}
    try:
        text = Path(path).read_text(encoding="utf-8")
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            sep = line.find(":")
            if sep == -1:
                continue
            key, value = line[:sep].strip(), line[sep + 1:].strip()
            if key:
                result[key] = value
    except OSError as exc:
        print(f"[警告] 读取 token 文件失败: {exc}", flush=True)
    return result


TOKEN_FILE_PATH = os.environ.get("TOKEN_FILE_PATH") or str(BASE_DIR / "token")
token_config = _load_token_config(TOKEN_FILE_PATH)
if token_config:
    print(f"[INFO] 已从 token 文件读取参数: {', '.join(token_config)}", flush=True)


def cfg(key, default=""):
    for source in (token_config.get(key), os.environ.get(key)):
        if source is not None and str(source).strip():
            return str(source).strip()
    return default


TUIC_PORT = cfg("TUIC_PORT", "")
ARGO_PORT = cfg("ARGO_PORT", "8001")
ARGO_PROTOCOL = cfg("ARGO_PROTOCOL", "quic")
ARGO_CONNECTIONS = cfg("ARGO_CONNECTIONS", "1")
ARGO_DOMAIN = cfg("ARGO_DOMAIN", "")
ARGO_AUTH = cfg("ARGO_AUTH", "")
CFIP = cfg("CFIP", "www.visa.co.jp")

# ============================ 变量设置完成 ===============================

CFPORT = cfg("CFPORT", "443")
FILE_PATH = cfg("FILE_PATH", ".tmp")
URL_FILE_PATH = cfg("URL_FILE_PATH", "sub.txt")

TMP_DIR = BASE_DIR / FILE_PATH
CONFIG_PATH = TMP_DIR / "config.json"
SINGBOX_BIN = TMP_DIR / "web"
CLOUDFLARED_BIN = TMP_DIR / "bot"
CERT_PATH = TMP_DIR / "cert.pem"
KEY_PATH = TMP_DIR / "private.key"
UUID_PATH = TMP_DIR / "uuid.txt"
TUIC_PWD_PATH = TMP_DIR / "tuic_password.txt"

SINGBOX_VER = "1.11.4"
IS_ARM = platform.machine().lower() in ("arm", "arm64", "aarch64")
ARCH = "arm64" if IS_ARM else "amd64"
SINGBOX_URL = (
    f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_VER}/"
    f"sing-box-{SINGBOX_VER}-linux-{ARCH}.tar.gz"
)
CLOUDFLARED_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/"
    f"cloudflared-linux-{ARCH}"
)

IATA_MAP = {
    "HKG": "香港", "TPE": "台湾", "NRT": "日本", "HND": "日本", "KIX": "日本",
    "ICN": "韩国", "SIN": "新加坡", "BKK": "泰国", "MNL": "菲律宾", "SGN": "越南",
    "LAX": "美国", "DFW": "美国", "SJC": "美国", "SEA": "美国", "JFK": "美国", "ORD": "美国",
    "LHR": "英国", "FRA": "德国", "CDG": "法国", "AMS": "荷兰", "HEL": "芬兰",
}

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
DOMAIN_RE = re.compile(r"https://([a-zA-Z0-9-]+\.trycloudflare\.com)")
CONN_RE = re.compile(r"connIndex=(\d+)", re.I)
CONN_JSON_RE = re.compile(r'"connIndex":(\d+)', re.I)
LOC_RE = re.compile(r'(?:location|region)["=:\s]+([a-zA-Z0-9]{3,4})', re.I)
LOC_ALT_RE = re.compile(r"Registered tunnel connection.*?\b([A-Z0-9]{3,4})\b", re.I)


def log(msg):
    print(msg, flush=True)


def detect_total_ram_mb():
    for probe in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = Path(probe).read_text().strip()
            if raw and raw != "max":
                value = int(raw)
                if 0 < value < 9223372036854771712:
                    return max(1, value // 1024 // 1024)
        except (OSError, ValueError):
            pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if pages > 0 and page_size > 0:
            return max(1, pages * page_size // 1024 // 1024)
    except (ValueError, OSError, AttributeError):
        pass
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return max(1, int(line.split()[1]) // 1024)
    except (OSError, ValueError, IndexError):
        pass
    return 128


total_ram_mb = detect_total_ram_mb()
if total_ram_mb <= 160:
    singbox_mem, cloudflared_mem, dynamic_gogc, dynamic_procs = "35MiB", "75MiB", "30", "1"
elif total_ram_mb < 256:
    singbox_mem, cloudflared_mem, dynamic_gogc, dynamic_procs = "60MiB", "160MiB", "160", "1"
elif total_ram_mb < 352:
    singbox_mem, cloudflared_mem, dynamic_gogc, dynamic_procs = "80MiB", "200MiB", "210", "1"
elif total_ram_mb < 448:
    singbox_mem, cloudflared_mem, dynamic_gogc, dynamic_procs = "90MiB", "205MiB", "210", "1"
elif total_ram_mb < 576:
    singbox_mem, cloudflared_mem, dynamic_gogc, dynamic_procs = "100MiB", "210MiB", "210", "1"
else:
    singbox_mem, cloudflared_mem, dynamic_gogc = "256MiB", "512MiB", "250"
    dynamic_procs = os.environ.get("GOMAXPROCS") or "4"

log(f"[INFO] 检测到系统/容器内存: {total_ram_mb}MB | "
    f"sing-box: {singbox_mem} | cloudflared: {cloudflared_mem} | GOGC: {dynamic_gogc}")


def go_env(mem_limit):
    env = os.environ.copy()
    env.update({
        "GODEBUG": "madvdontneed=1,cgocheck=0,netdns=go,http2debug=0",
        "GOMAXPROCS": os.environ.get("GOMAXPROCS") or dynamic_procs,
        "GOGC": os.environ.get("GOGC") or dynamic_gogc,
        "GOMEMLIMIT": mem_limit,
        "MALLOC_ARENA_MAX": "2",
    })
    return env


def gen_password(seed):
    return hashlib.sha256((seed + "-tuic").encode()).hexdigest()[:32]


def gen_uuid(seed):
    h = hashlib.md5((seed + "-uuid").encode()).hexdigest()
    variant = (int(h[16:18], 16) & 0x3F | 0x80)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{variant:02x}{h[18:20]}-{h[20:32]}"


def load_or_create_identity():
    machine_seed = cfg("MACHINE_SEED", "")
    if not machine_seed and hasattr(os, "uname"):
        machine_seed = os.uname().nodename
    seed = machine_seed or "fixed-seed"
    password = cfg("TUIC_PASSWORD", "")
    if not password and TUIC_PWD_PATH.exists():
        password = TUIC_PWD_PATH.read_text(encoding="utf-8").strip()
    password = password or gen_password(seed)
    TUIC_PWD_PATH.write_text(password, encoding="utf-8")

    uuid = cfg("UUID", "")
    if not uuid and UUID_PATH.exists():
        uuid = UUID_PATH.read_text(encoding="utf-8").strip()
    uuid = (uuid or gen_uuid(seed)).lower()
    UUID_PATH.write_text(uuid, encoding="utf-8")
    return uuid, password


def download_file(url, target):
    target = Path(target)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=90) as response, open(target, "wb") as out:
            shutil.copyfileobj(response, out)
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise


def fetch_text(url, timeout=3.5):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace").strip()


def get_public_ip():
    override = cfg("SERVER_IP", "") or os.environ.get("CFIP", "").strip() or CFIP
    if override and override != "www.visa.co.jp":
        return override
    for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        try:
            ip = fetch_text(url)
            if ip:
                return ip
        except Exception:
            pass
    return "127.0.0.1"


def generate_certificates():
    if CERT_PATH.exists() and KEY_PATH.exists():
        return
    try:
        subprocess.run(["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-out", str(KEY_PATH)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-days", "3650", "-key", str(KEY_PATH),
                        "-out", str(CERT_PATH), "-subj", "/CN=bing.com"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        os.chmod(KEY_PATH, 0o600)
    except (OSError, subprocess.CalledProcessError) as exc:
        log(f"[警告] 证书生成失败: {exc}")


def extract_singbox(tar_path, target):
    with tarfile.open(tar_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            if member.name != "sing-box" and not member.name.endswith("/sing-box"):
                continue
            src = archive.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            return
    raise RuntimeError("压缩包中未找到 sing-box 可执行文件")


is_exiting = False
PROCS: Dict[str, Any] = {"web": None, "bot": None}


def start_singbox():
    while not is_exiting:
        try:
            if not SINGBOX_BIN.exists():
                log("正在下载 sing-box...")
                temp_tar = TMP_DIR / "singbox.tar.gz"
                download_file(SINGBOX_URL, temp_tar)
                try:
                    extract_singbox(temp_tar, SINGBOX_BIN)
                finally:
                    try:
                        temp_tar.unlink()
                    except OSError:
                        pass
            os.chmod(SINGBOX_BIN, 0o775)
            proc = subprocess.Popen(
                [str(SINGBOX_BIN), "run", "-c", str(CONFIG_PATH)],
                env=go_env(singbox_mem), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            log(f"[sing-box] 已启动 (PID {proc.pid})")
            return proc
        except Exception as exc:
            log(f"[错误] sing-box 启动失败: {exc}，5秒后重试...")
            if is_exiting:
                return None
            time.sleep(5)
    return None


def read_cloudflared_stderr(proc, deadline, is_fixed_tunnel, set_argo_link, update_sub_file):
    active_connections = {}
    assert proc.stderr is not None
    try:
        for raw_line in proc.stderr:
            if time.monotonic() > deadline:
                continue
            clean = ANSI_RE.sub("", raw_line)
            if not is_fixed_tunnel:
                match = DOMAIN_RE.search(clean)
                if match:
                    set_argo_link(match.group(1))
                    update_sub_file(True)

            conn_match = CONN_RE.search(clean) or CONN_JSON_RE.search(clean)
            loc_match = LOC_RE.search(clean) or LOC_ALT_RE.search(clean)
            if not loc_match:
                continue
            raw_code = loc_match.group(1).upper()
            iata_code = re.sub(r"[0-9]", "", raw_code)
            country = IATA_MAP.get(iata_code, iata_code)
            conn_id = conn_match.group(1) if conn_match else str(len(active_connections))
            if conn_id not in active_connections:
                active_connections[conn_id] = raw_code
                log(f"[Cloudflare CDN] 已连接边缘节点：{raw_code}（{country}） | "
                    f"协议：{ARGO_PROTOCOL.lower()}")
    except Exception:
        pass


def start_cloudflared(argo_args, is_fixed_tunnel, set_argo_link, update_sub_file):
    while not is_exiting:
        try:
            if not CLOUDFLARED_BIN.exists():
                log("正在下载 Cloudflared...")
                download_file(CLOUDFLARED_URL, CLOUDFLARED_BIN)
            os.chmod(CLOUDFLARED_BIN, 0o775)
            log("[Argo] 缺少有效域名或 Token，启动临时隧道..." if not is_fixed_tunnel
                else "[Argo] 检测到域名与 Token，启动固定隧道...")
            proc = subprocess.Popen(
                [str(CLOUDFLARED_BIN), *argo_args],
                env=go_env(cloudflared_mem), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
                start_new_session=True,
            )
            log(f"[Cloudflared] 已启动 (PID {proc.pid})")
            reader = threading.Thread(
                target=read_cloudflared_stderr,
                args=(proc, time.monotonic() + 60, is_fixed_tunnel, set_argo_link, update_sub_file),
                daemon=True,
            )
            reader.start()
            return proc
        except Exception as exc:
            log(f"[错误] cloudflared 启动失败: {exc}，5秒后重试...")
            if is_exiting:
                return None
            time.sleep(5)
    return None


def kill_stale_processes(enable_tuic, tuic_port):
    if os.environ.get("KILL_STALE", "1") == "0":
        return
    if shutil.which("pkill"):
        commands = [["pkill", "-9", "-x", name] for name in ("sing-box", "cloudflared")]
        commands += [["pkill", "-9", "-f", str(binary)]
                     for binary in (SINGBOX_BIN, CLOUDFLARED_BIN)]
        for command in commands:
            try:
                subprocess.run(command, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, check=False)
            except OSError:
                pass
    if enable_tuic and shutil.which("fuser"):
        try:
            subprocess.run(["fuser", "-k", "-9", f"{tuic_port}/udp"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=False)
        except OSError:
            pass


def cleanup(signum=None, frame=None):
    global is_exiting
    is_exiting = True
    for name, proc in list(PROCS.items()):
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                log(f"[INFO] 已终止 {name} (PID {proc.pid})")
            except OSError:
                pass


def to_port(value, default=0):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def main():
    enable_argo = bool(ARGO_PORT and ARGO_PORT.strip() != "0")
    enable_tuic = bool(TUIC_PORT and TUIC_PORT.strip() != "0")
    if not enable_argo and not enable_tuic:
        log("[退出] 未配置 ARGO_PORT 或 TUIC_PORT")
        return

    TMP_DIR.mkdir(parents=True, exist_ok=True)
    kill_stale_processes(enable_tuic, TUIC_PORT)

    uuid, tuic_password = load_or_create_identity()
    ws_path = f"/{uuid}-vless"

    inbounds = []
    if enable_argo:
        inbounds.append({
            "type": "vless", "tag": "vless-in", "listen": "127.0.0.1",
            "listen_port": to_port(ARGO_PORT, 8001),
            "users": [{"uuid": uuid}],
            "transport": {"type": "ws", "path": ws_path},
        })
    if enable_tuic:
        generate_certificates()
        inbounds.append({
            "type": "tuic", "tag": "tuic-in", "listen": "::",
            "listen_port": to_port(TUIC_PORT),
            "users": [{"uuid": uuid, "password": tuic_password}],
            "congestion_control": "bbr",
            "tls": {
                "enabled": True, "alpn": ["h3"],
                "certificate_path": str(CERT_PATH), "key_path": str(KEY_PATH),
            },
        })

    CONFIG_PATH.write_text(json.dumps({
        "log": {"level": "panic"},
        "dns": {
            "servers": [{"tag": "local-sys-dns", "address": "local", "detour": "direct"}],
            "strategy": "prefer_ipv4",
            "independent_cache": True,
            "cache_capacity": 4096,
        },
        "inbounds": inbounds,
        "outbounds": [{"type": "direct", "tag": "direct", "udp_fragment": True}],
        "route": {"auto_detect_interface": True, "final": "direct"},
    }, ensure_ascii=False), encoding="utf-8")

    PROCS["web"] = start_singbox()

    argo_node_link = ""
    tuic_node_link = ""
    has_printed_console = False
    domain_trim, auth_trim = ARGO_DOMAIN.strip(), ARGO_AUTH.strip()
    is_fixed_tunnel = bool(domain_trim and len(auth_trim) > 30)

    def update_sub_file(force_console=False):
        nonlocal has_printed_console
        raw = "\r\n".join(link for link in (argo_node_link, tuic_node_link) if link)
        if not raw:
            return
        base64_sub = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        formatted = (f"====================== Base64 链接 ==========================\n"
                     f"{base64_sub}\n"
                     f"==============================================================")
        if not has_printed_console or force_console:
            log("\n" + formatted)
            has_printed_console = True
        try:
            Path(URL_FILE_PATH).write_text(formatted, encoding="utf-8")
            log(f"[链接] Base64 已写入: {URL_FILE_PATH}")
        except OSError:
            pass

    def set_argo_link(domain):
        nonlocal argo_node_link
        argo_node_link = (
            f"vless://{uuid}@{CFIP}:{CFPORT}?encryption=none&security=tls&sni={domain}"
            f"&fp=chrome&type=ws&host={domain}&path={urllib.parse.quote(ws_path, safe='')}"
            f"#Argo_Easyshare"
        )

    if enable_tuic:
        public_ip = get_public_ip()
        tuic_node_link = (
            f"tuic://{uuid}:{tuic_password}@{public_ip}:{TUIC_PORT}"
            f"?sni=www.bing.com&alpn=h3&congestion_control=bbr&allowInsecure=1#TUIC_Easyshare"
        )

    argo_args = None
    if enable_argo:
        argo_args = [
            "tunnel", "--no-autoupdate", "--retries", "5", "--grace-period", "1s",
            "--protocol", ARGO_PROTOCOL.lower(), "--ha-connections", ARGO_CONNECTIONS,
        ]
        log(f"[Cloudflared] 正在启动...")
        log(f"[Cloudflared] 启动参数: {' '.join(argo_args)}")
        if is_fixed_tunnel:
            argo_args.extend(["run", "--token", auth_trim])
            set_argo_link(domain_trim)
        else:
            argo_args.extend(["--url", f"http://127.0.0.1:{ARGO_PORT}"])
        PROCS["bot"] = start_cloudflared(
            argo_args, is_fixed_tunnel, set_argo_link, update_sub_file)
        if is_fixed_tunnel:
            update_sub_file(True)
    else:
        update_sub_file()

    signal.signal(signal.SIGINT, cleanup)
    signal.signal(signal.SIGTERM, cleanup)

    while not is_exiting:
        for name, proc in list(PROCS.items()):
            if proc is None or proc.poll() is None or is_exiting:
                continue
            log(f"[警告] {name} 意外退出 (code: {proc.returncode})，3秒后自动重连...")
            time.sleep(3)
            if is_exiting:
                break
            if name == "web":
                PROCS["web"] = start_singbox()
            elif name == "bot" and argo_args is not None:
                PROCS["bot"] = start_cloudflared(
                    argo_args, is_fixed_tunnel, set_argo_link, update_sub_file)
        if not is_exiting:
            time.sleep(0.5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        cleanup()
    except Exception as exc:
        log(f"[错误] {exc}")
        sys.exit(1)
