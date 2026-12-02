"""Sandboxed image decoder: run only as a child process, ``python -I decode.py <mode> ...``, under rlimits
(``app.regional.media.sandbox``). It imports nothing from the application: the standard library and Pillow only.

Modes:

* ``sanitize <in> <out.png> <FORMAT> <max_pixels>``: decode an untrusted file with exactly one Pillow format
  (``JPEG``, ``PNG`` or ``WEBP``) and write a new PNG of its pixels only. ``Image.MAX_IMAGE_PIXELS`` is set to the
  limit and Pillow's ``DecompressionBombWarning`` is an error, so anything over the limit is refused before the
  pixels are decoded; the size from the header is checked again. The EXIF orientation is applied first (so OCR
  reads a rotated photo upright), then the pixels are pasted into a fresh image: EXIF (GPS included), ICC profiles,
  XMP, text chunks, comments and every other ancillary field are left behind, as is anything appended to the file.
  Only the first frame of an animated image is kept.
* ``thumb <in.png> <out.png> <max_side>``: a smaller PNG of a PNG this decoder wrote (the vision input).

Prints one JSON object on stdout, ``{"ok": true, "width": W, "height": H}`` or ``{"ok": false, "error": "<code>"}``,
and exits 0 or 3 (refused). Error codes: decompression_bomb, too_many_pixels, unidentified, corrupt, memory,
bad_arguments.
"""

from __future__ import annotations

import json
import sys
import warnings
from typing import Any

REFUSED = 3
CLEAN_MODES = ("1", "L", "LA", "RGB", "RGBA")


class Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload))
    sys.stdout.flush()


def _clean_copy(image: Any) -> Any:
    from PIL import Image

    if image.mode not in CLEAN_MODES:
        has_alpha = image.mode in ("PA", "RGBa", "La") or "transparency" in image.info
        image = image.convert("RGBA" if has_alpha or image.mode == "P" else "RGB")
    clean = Image.new(image.mode, image.size)
    clean.paste(image)
    clean.info = {}
    return clean


def _open(path: str, fmt: str, max_pixels: int) -> Any:
    from PIL import Image, ImageOps

    try:
        with Image.open(path, formats=[fmt]) as image:
            width, height = image.size
            if width <= 0 or height <= 0 or width * height > max_pixels:
                raise Refused("too_many_pixels")
            if getattr(image, "n_frames", 1) > 1:
                image.seek(0)
            image.load()
            upright = ImageOps.exif_transpose(image) or image
            return _clean_copy(upright)
    except Refused:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        raise Refused("decompression_bomb") from None
    except Warning:  # any other decoder warning (corrupt EXIF, malformed frames ...) refuses the image too
        raise Refused("corrupt") from None
    except Image.UnidentifiedImageError:
        raise Refused("unidentified") from None
    except MemoryError:
        raise Refused("memory") from None
    except (OSError, SyntaxError, ValueError, EOFError, IndexError, KeyError, TypeError, ZeroDivisionError):
        raise Refused("corrupt") from None


def sanitize(src: str, dst: str, fmt: str, max_pixels: int) -> dict[str, Any]:
    from PIL import Image

    if fmt not in ("JPEG", "PNG", "WEBP") or max_pixels <= 0:
        raise Refused("bad_arguments")
    Image.MAX_IMAGE_PIXELS = max_pixels
    clean = _open(src, fmt, max_pixels)
    clean.save(dst, "PNG", compress_level=6)
    return {"ok": True, "width": clean.width, "height": clean.height}


def thumb(src: str, dst: str, max_side: int) -> dict[str, Any]:
    from PIL import Image

    if max_side < 16:
        raise Refused("bad_arguments")
    Image.MAX_IMAGE_PIXELS = 40_000_000
    clean = _open(src, "PNG", 40_000_000)
    clean.thumbnail((max_side, max_side))
    clean.save(dst, "PNG", compress_level=6)
    return {"ok": True, "width": clean.width, "height": clean.height}


def main(argv: list[str]) -> int:
    warnings.simplefilter("error")  # DecompressionBombWarning (and any other decoder warning) refuses the image
    try:
        if len(argv) == 5 and argv[0] == "sanitize":
            result = sanitize(argv[1], argv[2], argv[3], int(argv[4]))
        elif len(argv) == 4 and argv[0] == "thumb":
            result = thumb(argv[1], argv[2], int(argv[3]))
        else:
            raise Refused("bad_arguments")
    except Refused as exc:
        _emit({"ok": False, "error": exc.code})
        return REFUSED
    except ValueError:
        _emit({"ok": False, "error": "bad_arguments"})
        return REFUSED
    _emit(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
