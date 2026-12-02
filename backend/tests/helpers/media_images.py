"""Synthetic test images for Module 8 stage 5 (image analysis), generated in code. No third-party images.

``jpeg_with_gps`` writes an EXIF block with a GPS position (Tashkent's coordinates, a public city centre) and a
camera make; ``png_with_metadata`` adds a text chunk (an e-mail address) and an ICC profile; ``png_header`` builds a
valid PNG whose header claims any size (a decompression bomb without the memory cost); ``with_zip`` appends a ZIP
archive (a polyglot).
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib

from PIL import ExifTags, Image, ImageDraw, ImageFont, PngImagePlugin

GPS_LATITUDE = (41.0, 18.0, 0.0)
GPS_LONGITUDE = (69.0, 16.0, 0.0)


def _image(size: tuple[int, int] = (64, 48), color: tuple[int, int, int] = (200, 30, 30)) -> Image.Image:
    image = Image.new("RGB", size, color)
    draw = ImageDraw.Draw(image)
    draw.rectangle((4, 4, size[0] // 2, size[1] // 2), fill=(20, 20, 220))
    return image


def jpeg_with_gps(size: tuple[int, int] = (64, 48), *, orientation: int | None = None) -> bytes:
    exif = Image.Exif()
    exif[ExifTags.Base.Make] = "ExampleCam"
    if orientation is not None:
        exif[ExifTags.Base.Orientation] = orientation
    gps = exif.get_ifd(ExifTags.IFD.GPSInfo)
    gps[ExifTags.GPS.GPSLatitudeRef] = "N"
    gps[ExifTags.GPS.GPSLatitude] = GPS_LATITUDE
    gps[ExifTags.GPS.GPSLongitudeRef] = "E"
    gps[ExifTags.GPS.GPSLongitude] = GPS_LONGITUDE
    buf = io.BytesIO()
    _image(size).save(buf, "JPEG", exif=exif, quality=90)
    return buf.getvalue()


def jpeg(size: tuple[int, int] = (64, 48), color: tuple[int, int, int] = (200, 30, 30)) -> bytes:
    buf = io.BytesIO()
    _image(size, color).save(buf, "JPEG", quality=85)
    return buf.getvalue()


def png_with_metadata(size: tuple[int, int] = (40, 30)) -> bytes:
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", "someone@example.com")
    info.add_text("Comment", "GPS 41.3111,69.2797")
    buf = io.BytesIO()
    _image(size).save(buf, "PNG", pnginfo=info, icc_profile=b"\0" * 128)
    return buf.getvalue()


def png(size: tuple[int, int] = (40, 30)) -> bytes:
    buf = io.BytesIO()
    _image(size).save(buf, "PNG")
    return buf.getvalue()


def webp(size: tuple[int, int] = (40, 30)) -> bytes:
    buf = io.BytesIO()
    _image(size).save(buf, "WEBP", quality=80)
    return buf.getvalue()


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def png_header(width: int, height: int) -> bytes:
    """A well-formed PNG that *claims* ``width`` x ``height`` (1-bit grey) with one tiny IDAT: Pillow sees the size in
    the header, so the pixel limit is tested without allocating the image."""
    ihdr = struct.pack(">IIBBBBB", width, height, 1, 0, 0, 0, 0)
    idat = zlib.compress(b"\x00" * 64)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def with_zip(image: bytes) -> bytes:
    """``image`` with a ZIP archive appended (a JPEG+ZIP polyglot)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("payload.txt", "not an image")
    return image + buf.getvalue()


def text_image(lines: list[str], *, size: tuple[int, int] = (900, 260)) -> bytes:
    """Black text on white (for the OCR test), PNG."""
    image = Image.new("RGB", size, (255, 255, 255))
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default(size=40)
    for index, line in enumerate(lines):
        draw.text((20, 20 + index * 60), line, fill=(0, 0, 0), font=font)
    buf = io.BytesIO()
    image.save(buf, "PNG")
    return buf.getvalue()
