"""Layer 2 on-demand lazy-started scrubbed-env Pillow media helper subprocess.

Isolates untrusted C-extension Pillow decoding/resizing/GIF-frame stitching from
``hakimi-core`` (zero GIL blocking, zero segfault blast radius, zero secrets in env,
0 idle memory via 120s self-exit).

Python 3.9+ stdlib (+ optional Pillow inside subprocess only).
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import sys
import time
from typing import Any, Dict, Optional, Tuple

from hakimi.infra import env as _env
from hakimi.infra import proc as _proc

DEFAULT_IDLE_SECS = 120.0
DEFAULT_OP_TIMEOUT = 10.0
DEFAULT_MAX_CONCURRENCY = 2
MAX_ANIM_FRAMES = 64


def _process_image_bytes(raw_bytes: bytes, *, max_dim: int = 1280, quality: int = 82) -> Dict[str, Any]:
    """Normalize/resize an image (or animated GIF -> up to 3-frame horizontal strip) using optional Pillow."""
    if not raw_bytes:
        return {"ok": False, "error": "empty_image"}
    try:
        from PIL import Image, ImageOps  # type: ignore
    except ImportError:
        # Pure-stdlib pass-through when Pillow is not installed
        mime = "image/png" if raw_bytes.startswith(b"\x89PNG") else (
            "image/gif" if raw_bytes.startswith(b"GIF8") else (
                "image/webp" if raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP" else "image/jpeg"
            )
        )
        return {"ok": True, "mime": mime, "b64": base64.b64encode(raw_bytes).decode("ascii"), "pillow": False}

    def _to_rgb_white_bg(img: Any) -> Any:
        if img.mode == "RGB":
            return img
        if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in getattr(img, "info", {})):
            rgba = img.convert("RGBA")
            bg = Image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[-1])
            return bg
        return img.convert("RGB")

    try:
        Image.MAX_IMAGE_PIXELS = 25_000_000
        with Image.open(io.BytesIO(raw_bytes)) as im:
            w, h = getattr(im, "size", (0, 0))
            if w <= 0 or h <= 0 or (w * h) > 25_000_000:
                return {"ok": False, "error": "image_pixels_exceeded"}
            # Bounded animated frame probe (NEVER read `im.n_frames`, which walks all frames in huge GIFs!)
            frame_count = 1
            if hasattr(im, "seek"):
                for idx in range(1, MAX_ANIM_FRAMES):
                    try:
                        im.seek(idx)
                        frame_count = idx + 1
                    except EOFError:
                        break
                    except Exception:
                        break
            if frame_count > 1:
                # Stitch up to 3 representative frames (start, middle, end) horizontally
                picks = sorted({0, frame_count // 2, frame_count - 1})
                frames = []
                for idx in picks:
                    im.seek(idx)
                    fw, fh = getattr(im, "size", (0, 0))
                    if fw <= 0 or fh <= 0 or (fw * fh) > 25_000_000:
                        return {"ok": False, "error": "image_pixels_exceeded"}
                    fr = _to_rgb_white_bg(im)
                    fr.thumbnail((max_dim // max(1, len(picks)), max_dim))
                    frames.append(fr)
                total_w = sum(f.width for f in frames)
                max_h = max(f.height for f in frames)
                canvas = Image.new("RGB", (total_w, max_h), (255, 255, 255))
                x = 0
                for f in frames:
                    canvas.paste(f, (x, 0))
                    x += f.width
                out_im = canvas
            else:
                im.seek(0)
                transposed = ImageOps.exif_transpose(im)
                out_im = _to_rgb_white_bg(transposed)
                out_im.thumbnail((max_dim, max_dim))
            buf = io.BytesIO()
            out_im.save(buf, format="JPEG", quality=max(40, min(95, int(quality))), optimize=True)
            data = buf.getvalue()
            return {
                "ok": True,
                "mime": "image/jpeg",
                "b64": base64.b64encode(data).decode("ascii"),
                "width": out_im.width,
                "height": out_im.height,
                "pillow": True,
            }
    except Exception as exc:
        return {"ok": False, "error": f"decode_failed:{type(exc).__name__}"}


def _worker_main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            raw_bytes = base64.b64decode(str(req.get("b64") or ""), validate=False)
            res = _process_image_bytes(
                raw_bytes,
                max_dim=int(req.get("max_dim") or 1280),
                quality=int(req.get("quality") or 82),
            )
            res["id"] = req_id
        except Exception as exc:
            res = {"id": req_id, "ok": False, "error": type(exc).__name__}
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
        sys.stdout.flush()


class MediaHelperClient:
    """Lazy-started, auto-exiting (120s idle), bounded (Semaphore(2)) media subprocess client."""

    def __init__(
        self,
        *,
        idle_secs: float = DEFAULT_IDLE_SECS,
        op_timeout: float = DEFAULT_OP_TIMEOUT,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        project_dir: str = _env.PROJECT_DIR,
    ) -> None:
        self._idle_secs = max(0.1, float(idle_secs))
        self._op_timeout = max(1.0, float(op_timeout))
        self._max_concurrency = max(1, int(max_concurrency))
        self._sem: Optional[asyncio.Semaphore] = None
        self._project_dir = project_dir
        self._io_lock: Optional[asyncio.Lock] = None
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._req_id = 0
        self._last_used = 0.0
        self._idle_task: Optional[asyncio.Task] = None

    def _ensure_primitives(self) -> Tuple[asyncio.Semaphore, asyncio.Lock]:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self._max_concurrency)
        if self._io_lock is None:
            self._io_lock = asyncio.Lock()
        return self._sem, self._io_lock

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    async def _ensure_started(self) -> None:
        if self.is_running:
            return
        py_bin = _env.resolve_python_bin(self._project_dir)
        sub_env = _env.build_scrubbed_env(keep_home=False, extra={"PYTHONPATH": self._project_dir})
        kwargs: Dict[str, Any] = {
            "cwd": self._project_dir,
            "env": sub_env,
            "stdin": asyncio.subprocess.PIPE,
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.DEVNULL,
            "limit": 24 * 1024 * 1024,
        }
        kwargs.update(_proc.isolated_popen_kwargs())
        self._proc = await asyncio.create_subprocess_exec(
            py_bin, "-m", "hakimi.acp.media_helper", **kwargs
        )
        self._last_used = time.monotonic()
        self._arm_idle_timer()

    def _arm_idle_timer(self) -> None:
        if self._idle_task and not self._idle_task.done():
            self._idle_task.cancel()

        async def _watchdog() -> None:
            try:
                while True:
                    await asyncio.sleep(max(0.05, min(15.0, self._idle_secs / 2.0)))
                    if not self.is_running:
                        return
                    if (time.monotonic() - self._last_used) >= self._idle_secs:
                        if await self.stop_if_idle():
                            return
            except asyncio.CancelledError:
                pass

        self._idle_task = asyncio.create_task(_watchdog())

    async def stop_if_idle(self) -> bool:
        """Re-check idle deadline under ``io_lock`` before stopping (prevents idle TOCTOU)."""
        _, io_lock = self._ensure_primitives()
        async with io_lock:
            if not self.is_running:
                return True
            if (time.monotonic() - self._last_used) < self._idle_secs:
                return False
            await self._stop_locked()
            return True

    async def normalize_image(
        self, raw_bytes: bytes, *, max_dim: int = 1280, quality: int = 82
    ) -> Dict[str, Any]:
        """Decode & resize ``raw_bytes`` in the isolated subprocess (10s hard timeout, 1x pipe-EOF retry)."""
        sem, io_lock = self._ensure_primitives()
        payload_b64 = base64.b64encode(raw_bytes).decode("ascii")
        async with sem:
            async with io_lock:
                for attempt in range(2):
                    pipe_inflight = False
                    was_running = self.is_running
                    try:
                        await self._ensure_started()
                        assert self._proc and self._proc.stdin and self._proc.stdout
                        self._req_id += 1
                        rid = self._req_id
                        req = {
                            "id": rid,
                            "b64": payload_b64,
                            "max_dim": int(max_dim),
                            "quality": int(quality),
                        }
                        self._last_used = time.monotonic()
                        pipe_inflight = True
                        self._proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
                        await asyncio.wait_for(self._proc.stdin.drain(), timeout=self._op_timeout)
                        raw_line = await asyncio.wait_for(self._proc.stdout.readline(), timeout=self._op_timeout)
                        self._last_used = time.monotonic()
                        if not raw_line:
                            raise EOFError("media_helper_eof")
                        pipe_inflight = False
                        resp = json.loads(raw_line.decode("utf-8", errors="replace"))
                        if resp.get("id") != rid:
                            raise RuntimeError("media_helper_id_mismatch")
                        return resp
                    except (EOFError, BrokenPipeError, ConnectionResetError) as exc:
                        await self._stop_locked()
                        if attempt == 0 and was_running:
                            continue
                        return {"ok": False, "error": f"media_helper_failed:{type(exc).__name__}"}
                    except Exception as exc:
                        await self._stop_locked()
                        return {"ok": False, "error": f"media_helper_failed:{type(exc).__name__}"}
                    except BaseException:
                        if pipe_inflight or self.is_running:
                            stop_task = asyncio.ensure_future(self._stop_locked())
                            try:
                                await asyncio.shield(stop_task)
                            except BaseException:
                                pass
                        raise
                return {"ok": False, "error": "media_helper_failed:EOFError"}

    async def _stop_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.is_closing():
                proc.stdin.close()
        except Exception:
            pass
        if proc.returncode is None:
            await _proc.akill_process_tree(proc, graceful_timeout=0.3, kill_timeout=1.0)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass

    async def stop(self) -> None:
        cur_task = asyncio.current_task()
        idle_task = self._idle_task
        self._idle_task = None
        if idle_task is not None and idle_task is not cur_task and not idle_task.done():
            idle_task.cancel()
        _, io_lock = self._ensure_primitives()
        async with io_lock:
            await self._stop_locked()


if __name__ == "__main__":
    _worker_main()
