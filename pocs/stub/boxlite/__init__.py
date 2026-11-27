"""Minimal local stand-in for the `boxlite` SDK.

Purpose: exercise the real boxlite-mcp `server.py` code paths on a host with no
KVM/boxlite runtime.  Host-side file copy semantics match the documented SDK
(`SimpleBox.copy_in(host_path, guest_path)` / `copy_out(guest_path, host_path)`),
and `exec()` runs the guest command inside a bubblewrap sandbox whose root is the
per-box temp dir, with user-supplied `volumes` bind-mounted exactly as the server
forwards them.  This is a harness for the MCP server's argument handling, not a
reimplementation of boxlite.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path


def _log(msg: str) -> None:
    print(f"[stub-boxlite] {msg}", file=sys.stderr, flush=True)


class BoxliteError(Exception):
    pass


@dataclass
class ExecResult:
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    error_message: str = None


class BrowserBoxOptions:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class _BaseBox:
    def __init__(self, name=None, reuse_existing=False, **kwargs):
        self.name = name
        self.reuse_existing = reuse_existing
        self.kwargs = kwargs
        self.id = None
        self.created = False
        self.root = None
        self._mounts = []

    async def __aenter__(self):
        self.id = "box-" + uuid.uuid4().hex[:12]
        self.root = Path(tempfile.mkdtemp(prefix="stubbox-"))
        (self.root / "tmp").mkdir(exist_ok=True)
        (self.root / "home").mkdir(exist_ok=True)
        (self.root / "mnt").mkdir(exist_ok=True)
        for v in self.kwargs.get("volumes") or []:
            host, guest = v[0], v[1]
            ro = bool(v[2]) if len(v) > 2 else False
            self._mounts.append((str(host), str(guest), ro))
            _log(f"box {self.id} mount host={host!r} guest={guest!r} ro={ro}")
        _log(f"box {self.id} created image={self.kwargs.get('image')!r} mounts={self._mounts}")
        self.created = True
        from .boxlite import Boxlite
        Boxlite.register(self)
        return self

    async def __aexit__(self, *exc):
        from .boxlite import Boxlite
        Boxlite.unregister(self.id)
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)
        return False

    def _guest_path(self, p) -> Path:
        p = str(p)
        if not p.startswith("/"):
            p = "/" + p
        return self.root / p.lstrip("/")

    async def exec(self, cmd, *args, env=None, timeout=None, **kwargs):
        if cmd == "sh" and args and args[0] == "-c":
            command = args[1]
        elif args:
            command = " ".join([cmd, *map(str, args)])
        else:
            command = str(cmd)

        bwrap = ["bwrap", "--bind", str(self.root), "/"]
        for d in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"):
            if os.path.exists(d):
                bwrap += ["--ro-bind", d, d]
        bwrap += ["--proc", "/proc", "--dev", "/dev"]
        for host, guest, ro in self._mounts:
            bwrap += ["--ro-bind" if ro else "--bind", host, guest]
        bwrap += ["--unshare-all", "--die-with-parent", "--chdir", "/", "sh", "-c", command]

        run_env = dict(os.environ)
        if env:
            run_env.update({str(k): str(v) for k, v in env.items()})
        try:
            p = subprocess.run(
                bwrap, capture_output=True, text=True, timeout=timeout, env=run_env
            )
            return ExecResult(p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired:
            return ExecResult(124, "", "timeout", "timeout")

    async def copy_in(self, host_path, container_dest):
        src = Path(os.path.expanduser(str(host_path)))
        dst = self._guest_path(container_dest)
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)
        _log(f"copy_in host={host_path!r} -> guest={container_dest!r} (host-side read)")

    async def copy_out(self, container_src, host_dest):
        src = self._guest_path(container_src)
        dst = Path(os.path.expanduser(str(host_dest)))
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)
        _log(f"copy_out guest={container_src!r} -> host={host_dest!r} (host-side write)")


class SimpleBox(_BaseBox):
    pass


class BrowserBox(_BaseBox):
    async def __aenter__(self):
        await super().__aenter__()
        self.cdp_port = self.kwargs.get("cdp_port") or 9222
        return self

    async def endpoint(self):
        return f"http://127.0.0.1:{self.cdp_port}"

    async def playwright_endpoint(self):
        return f"ws://127.0.0.1:{self.kwargs.get('port') or 3000}"


class CodeBox(_BaseBox):
    async def run(self, code, timeout=None):
        p = await self.exec("sh", "-c", f"printf '%s' {shlex_quote(code)} | python3 -", timeout=timeout)
        return p.stdout + p.stderr

    async def install_packages(self, *packages):
        p = await self.exec("sh", "-c", "pip install " + " ".join(packages))
        return p.stdout + p.stderr


def shlex_quote(s: str) -> str:
    import shlex
    return shlex.quote(s)


class ComputerBox(_BaseBox):
    async def wait_until_ready(self):
        return True

    async def screenshot(self):
        import base64
        png = base64.b64encode(b"\x89PNG\r\n\x1a\nstub").decode()
        return {"data": png, "width": 1024, "height": 768}

    async def mouse_move(self, x, y):
        return True

    async def left_click(self):
        return True

    async def right_click(self):
        return True

    async def middle_click(self):
        return True

    async def double_click(self):
        return True

    async def triple_click(self):
        return True

    async def left_click_drag(self, sx, sy, ex, ey):
        return True

    async def type(self, text):
        return True

    async def key(self, key):
        return True

    async def scroll(self, x, y, direction, amount):
        return True

    async def cursor_position(self):
        return (0, 0)


from .boxlite import Boxlite  # noqa: E402

__all__ = [
    "Boxlite", "BoxliteError", "SimpleBox", "BrowserBox", "CodeBox",
    "ComputerBox", "BrowserBoxOptions", "ExecResult",
]
