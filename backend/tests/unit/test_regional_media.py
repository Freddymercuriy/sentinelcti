# ruff: noqa: RUF001 - multilingual identity-document labels (Cyrillic letters are intended)
"""Module 8 stage 5 (image analysis): intake policy, sandboxed decoding, the personal-data detector, vision
post-validation and the connectors' image references. Every image is generated in code (tests/helpers)."""

from __future__ import annotations

import base64
import io
import json
import signal
import sys
from pathlib import Path

import httpx
import pytest
import respx
from PIL import ExifTags, Image

from app.feeds.base import ReportObservation
from app.regional.connectors.html import article_image
from app.regional.connectors.rss import parse_feed
from app.regional.dictionary import Matcher
from app.regional.llm.base import InvalidOutput
from app.regional.media import detect, policy
from app.regional.media.process import DecodeError, decode, masked_ocr
from app.regional.media.refs import ImageRef
from app.regional.media.sandbox import MIB, Limits, run_limited
from app.regional.media.vision import VISION_SCHEMA, OllamaVision, VisionOutput, post_validate
from app.regional.seeds import seed_term_specs
from app.regional.telegram.observe import TelegramPost, build_observation, check_minimal
from app.regional.telegram.web import parse_page
from tests.helpers import media_images as images

MATCHER = Matcher(seed_term_specs())
CDN = "https://cdn4.telesco.pe/file/Yx9Q2bW7kLmN3pR8sT1uV4wX6zA0cD5eF7gH9jK2mN4pQ6rS8tU0vW2xY4zA6bC8dE0fG2hJ4kL6mN8.jpg"


# --------------------------------------------------------------------------- URLs


def test_telegram_images_come_only_from_the_telegram_cdn():
    assert policy.candidate_urls("telegram_web", None, [CDN]) == [CDN]
    refused = [
        "http://cdn4.telesco.pe/file/a.jpg",  # not https
        "https://cdn4.telesco.pe:8443/file/a.jpg",  # not the default port
        "https://user@cdn4.telesco.pe/file/a.jpg",  # user-info
        "https://cdn9.telesco.pe/file/a.jpg",  # not one of cdn1-cdn5
        "https://cdn4.telegram-cdn.org/file/a.jpg",  # unconfirmed host: fail closed
        "https://telesco.pe.attacker.example/file/a.jpg",
        "https://t.me/s/channel",
        "javascript:alert(1)",
        "https://cdn4.telesco.pe/file/a.jpg?mail=someone@example.com",  # carries what the masker hides
    ]
    assert policy.candidate_urls("telegram_web", None, refused) == []


def test_web_sources_keep_only_their_own_or_allowed_hosts_at_most_four():
    config = {"url": "https://news.example/feed/", "allowed_hosts": ["img.news-cdn.example"]}
    urls = [
        "https://news.example/uploads/1.jpg",
        "https://news.example/uploads/1.jpg#fragment",  # same image once
        "https://img.news-cdn.example/2.png",
        "https://tracker.example/3.jpg",  # foreign host
        "https://news.example/4.webp",
        "https://news.example/5.jpg",
        "https://news.example/6.jpg",
    ]
    assert policy.candidate_urls("rss", config, urls) == [
        "https://news.example/uploads/1.jpg",
        "https://img.news-cdn.example/2.png",
        "https://news.example/4.webp",
        "https://news.example/5.jpg",
    ]


@pytest.mark.parametrize("connector", ["telegram_mtproto", "onion", "ransomwarelive", "gdelt", "unknown"])
def test_no_other_connector_ever_yields_an_image_url(connector):
    config = {"url": "https://news.example/feed/"}
    assert policy.candidate_urls(connector, config, ["https://news.example/1.jpg", CDN]) == []


def test_media_settings_default_off_and_vision_needs_both_switches():
    class Row:
        media = None

    row = Row()
    assert not policy.media_enabled(row) and not policy.vision_switch(row)
    row.media = {"enabled": True}
    assert policy.media_enabled(row) and not policy.vision_switch(row)
    row.media = {"enabled": False, "vision_enabled": True}
    assert not policy.vision_switch(row)
    row.media = {"enabled": True, "vision_enabled": True}
    assert policy.vision_switch(row)


# --------------------------------------------------------------------------- files (before decoding)


@pytest.mark.parametrize(
    ("data", "content_type", "mime"),
    [
        (images.jpeg(), "image/jpeg", "image/jpeg"),
        (images.png(), "image/png; charset=binary", "image/png"),
        (images.webp(), "IMAGE/WEBP", "image/webp"),
    ],
)
def test_jpeg_png_and_webp_pass_when_type_and_magic_agree(data, content_type, mime):
    assert policy.check_file(data, content_type) == (mime, None)


@pytest.mark.parametrize(
    ("data", "content_type", "reason"),
    [
        (images.png(), "image/jpeg", "type_mismatch"),
        (b"GIF89a" + b"\0" * 64, "image/gif", "unsupported_type"),
        (b"<html>not an image</html>", "image/jpeg", "bad_magic"),
        (images.jpeg(), "text/html", "unsupported_type"),
        (images.jpeg(), None, "unsupported_type"),
        (images.with_zip(images.jpeg()), "image/jpeg", "polyglot"),
        (images.with_zip(images.png()), "image/png", "polyglot"),
        (images.jpeg() + b"#!/bin/sh\necho appended\n", "image/jpeg", "trailing_data"),
        (images.png() + b"tail", "image/png", "trailing_data"),
        (images.webp() + b"tail", "image/webp", "trailing_data"),
        (b"", "image/png", "empty"),
    ],
)
def test_wrong_magic_polyglots_and_trailing_data_are_refused(data, content_type, reason):
    assert policy.check_file(data, content_type) == (None, reason)


def test_files_over_five_megabytes_are_refused_before_anything_else():
    big = images.jpeg()[:-2] + b"\0" * (policy.MAX_IMAGE_BYTES) + b"\xff\xd9"
    assert policy.check_file(big, "image/jpeg") == (None, "too_large")


# --------------------------------------------------------------------------- sandboxed decoding


def _sanitize(tmp_path: Path, data: bytes, fmt: str, **kw) -> tuple[dict, Path]:
    src, dst = tmp_path / "in.bin", tmp_path / "out.png"
    src.write_bytes(data)
    return decode("sanitize", [str(src), str(dst), fmt, str(policy.MAX_IMAGE_PIXELS)], **kw), dst


def test_exif_gps_is_stripped_and_the_orientation_applied(tmp_path):
    original = Image.open(io.BytesIO(images.jpeg_with_gps(orientation=6)))
    assert dict(original.getexif().get_ifd(ExifTags.IFD.GPSInfo))  # the input really carries a GPS position

    info, out = _sanitize(tmp_path, images.jpeg_with_gps(orientation=6), "JPEG")

    clean = Image.open(out)
    assert clean.format == "PNG" and (info["width"], info["height"]) == (48, 64) == clean.size  # rotated upright
    assert dict(clean.getexif()) == {} and clean.info == {}
    raw = out.read_bytes()
    assert b"Exif" not in raw and b"ExampleCam" not in raw and b"eXIf" not in raw


def test_png_text_chunks_and_icc_profiles_are_dropped(tmp_path):
    source = images.png_with_metadata()
    assert b"tEXt" in source and b"iCCP" in source and b"someone@example.com" in source

    _, out = _sanitize(tmp_path, source, "PNG")

    raw = out.read_bytes()
    assert b"tEXt" not in raw and b"iCCP" not in raw and b"someone@example.com" not in raw
    assert Image.open(out).size == (40, 30)


def test_webp_is_re_encoded_to_png(tmp_path):
    info, out = _sanitize(tmp_path, images.webp(), "WEBP")
    assert info == {"ok": True, "width": 40, "height": 30} and out.read_bytes().startswith(policy.PNG_SIGNATURE)


@pytest.mark.parametrize(("width", "height"), [(30_000, 30_000), (7_000, 7_000), (40_001, 1_000)])
def test_decompression_bombs_and_oversized_pixel_counts_are_refused_unread(tmp_path, width, height):
    data = images.png_header(width, height)
    assert policy.check_file(data, "image/png") == ("image/png", None)  # small file, huge claim

    with pytest.raises(DecodeError) as caught:
        _sanitize(tmp_path, data, "PNG")

    assert caught.value.code in ("decode_decompression_bomb", "decode_too_many_pixels")
    assert caught.value.status == "rejected" and not (tmp_path / "out.png").exists()


def test_the_decoder_only_accepts_the_announced_format(tmp_path):
    with pytest.raises(DecodeError) as caught:
        _sanitize(tmp_path, images.png(), "JPEG")
    assert caught.value.code == "decode_unidentified"


def test_a_truncated_image_is_refused_as_corrupt(tmp_path):
    data = images.jpeg((400, 300))
    with pytest.raises(DecodeError) as caught:
        _sanitize(tmp_path, data[: len(data) // 2], "JPEG")
    assert caught.value.code in ("decode_corrupt", "decode_unidentified")


def test_the_wall_clock_kills_a_slow_decode(tmp_path):
    with pytest.raises(DecodeError) as caught:
        _sanitize(tmp_path, images.jpeg(), "JPEG", timeout=0.01)
    assert caught.value.code == "decode_timeout"


def test_the_cpu_rlimit_kills_a_busy_child():
    outcome = run_limited(
        [sys.executable, "-I", "-c", "while True: pass"],
        Limits(wall_seconds=20, cpu_seconds=1, address_space=512 * MIB),
    )
    assert not outcome.ok and not outcome.timed_out
    assert outcome.signal in (signal.SIGXCPU, signal.SIGKILL)


def test_the_address_space_rlimit_stops_a_memory_hog():
    outcome = run_limited(
        [sys.executable, "-I", "-c", "x = bytearray(768 * 1024 * 1024)"],
        Limits(wall_seconds=20, cpu_seconds=10, address_space=256 * MIB),
    )
    assert not outcome.ok and b"MemoryError" in outcome.stderr


def test_the_child_gets_a_minimal_environment(monkeypatch):
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "postgresql://secret@db/x")
    outcome = run_limited(
        [sys.executable, "-I", "-c", "import json, os; print(json.dumps(sorted(os.environ)))"],
        Limits(wall_seconds=20, cpu_seconds=5, address_space=512 * MIB),
    )
    assert outcome.ok and "SENTINEL_DATABASE_URL" not in json.loads(outcome.stdout)


# --------------------------------------------------------------------------- personal-data detector

MRZ = "P<UZBEXAMPLE<<SAMPLE<<<<<<<<<<<<<<<<<<<<<<<<<\nAA00000004UZB9001015M3001014<<<<<<<<<<<<<<06"


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (MRZ, "mrz"),
        ("P < U Z B E X A M P L E < < S A M P L E < < < < < < < < < < < < < < < < < <", "mrz"),
        ("Фамилия: ПРИМЕРОВ\nДата рождения: 01.01.1990\nМесто рождения: ТАШКЕНТ", "id_document"),
        ("Familiyasi: NAMUNA\nTug‘ilgan sanasi: 01.01.1990\nFuqaroligi: O‘ZBEKISTON", "id_document"),
        ("Туған күні: 01.01.1990\nАзаматтығы: ҚАЗАҚСТАН", "id_document"),
        ("Surname: SAMPLE\nDate of birth: 01 JAN 1990\nNationality: UZB", "id_document"),
    ],
)
def test_identity_documents_are_detected(text, reason):
    _, counts = masked_ocr(text)
    assert detect.assess(text, counts) == detect.Verdict(True, reason)


def test_a_list_of_people_is_detected_from_the_masked_placeholders():
    text = "\n".join(f"user{i} user{i}@example.com +998 90 123 45 6{i}" for i in range(3))
    masked, counts = masked_ocr(text)
    assert "@example.com" not in masked and counts.get("email") == 3
    assert detect.assess(text, counts) == detect.Verdict(True, "people_list")


@pytest.mark.parametrize(
    "text",
    [
        "HACKED BY EXAMPLE TEAM\nyour security is an illusion\ngov.example.uz",
        "Login to Example Bank Online\nUsername\nPassword\nSign in",
        "Q3 incidents by sector: banking 12, telecom 7, government 4",
        "Passport office opening hours changed",  # one label is not a document
    ],
)
def test_ordinary_screenshots_are_not_personal(text):
    _, counts = masked_ocr(text)
    assert detect.assess(text, counts) == detect.Verdict(False)


def test_ocr_text_is_masked_and_capped():
    masked, counts = masked_ocr("contact admin@example.com\n\n  card 4111 1111 1111 1111  \n" + "word " * 2000)
    assert "admin@example.com" not in masked and "4111" not in masked
    assert counts.get("email") == 1 and counts.get("card") == 1 and len(masked) <= 4000


# --------------------------------------------------------------------------- vision


def _vision(**kw) -> VisionOutput:
    values = {
        "image_kind": "defacement",
        "visible_domains": [],
        "visible_orgs": [],
        "visible_actors": [],
        "description_uz": "Rasmda buzib kirilgan veb-sayt sahifasi ko'rsatilgan, unda hujumchilar xabari bor.",
    }
    return VisionOutput(**(values | kw))


def test_vision_keeps_only_what_the_ocr_text_supports():
    ocr = "HACKED BY Silent Lynx\nportal.example.uz\nExample Ministry of Health"
    result = post_validate(
        _vision(
            visible_domains=["portal.example.uz", "PORTAL.EXAMPLE.UZ.", "invented.example.kz", "not a domain"],
            visible_orgs=["Example Ministry of Health", "Invented Bank"],
            visible_actors=["Silent Lynx", "YoroTrooper", "Invented Crew"],
        ),
        ocr,
        MATCHER,
    )
    assert result.visible_domains == ["portal.example.uz"]
    assert result.visible_orgs == ["Example Ministry of Health"]
    assert result.visible_actors == ["Silent Lynx", "YoroTrooper"]  # in the OCR text, or a dictionary actor
    assert result.reasons == {"domain_not_in_ocr": 2, "org_not_in_ocr": 1, "actor_not_in_ocr": 1}
    assert result.description_uz is not None and result.image_kind == "defacement"


@pytest.mark.parametrize(
    ("description", "reason"),
    [
        ("x" * 301, "description_length"),
        ("Короткое описание на кириллице, а не на латинице узбекского языка.", "description_cyrillic"),
        ("Rasmda Qozog'iston banki saytining skrinshoti ko'rsatilgan.", "description_foreign_country"),
        ("Rasmda CVE-2026-12345 zaifligi haqida e'lon ko'rsatilgan.", "description_unknown_cve"),
        ("Rasmda admin@example.uz manzili ko'rsatilgan sahifa tasvirlangan.", "description_unknown_domain"),
        ("Rasmda +998 90 123 45 67 telefon raqami ko'rsatilgan sahifa tasvirlangan.", "description_personal_data"),
    ],
)
def test_vision_descriptions_are_dropped_when_they_overreach(description, reason):
    result = post_validate(_vision(description_uz=description), "Toshkent shahar portali", MATCHER)
    assert result.description_uz is None and result.reasons[reason] == 1


def test_the_vision_description_may_name_the_items_own_country():
    text = "Rasmda Qozog'iston banki saytining skrinshoti ko'rsatilgan."
    assert post_validate(_vision(description_uz=text), "bank login", MATCHER).description_uz is None
    assert post_validate(_vision(description_uz=text), "bank login", MATCHER, item_countries=["KZ"]).description_uz


async def test_the_ollama_vision_call_sends_the_png_in_the_images_field():
    png = images.png()
    answer = _vision(visible_domains=["portal.example.uz"]).model_dump()
    async with respx.mock(assert_all_called=True) as mock:
        route = mock.post("http://ollama.test:11434/api/chat").respond(
            json={"message": {"content": json.dumps(answer)}, "done_reason": "stop", "prompt_eval_count": 812}
        )
        provider = OllamaVision("http://ollama.test:11434", "qwen3.5:9b", timeout=5)
        result = await provider.describe(png)
        await provider.aclose()
    body = json.loads(route.calls.last.request.content)
    user = body["messages"][1]
    assert body["format"] == VISION_SCHEMA and body["think"] is False and body["stream"] is False
    assert user["role"] == "user" and base64.b64decode(user["images"][0]) == png
    assert "images" not in body["messages"][0]
    assert result.output.image_kind == "defacement" and result.prompt_tokens == 812 and result.output_tokens == 0


@pytest.mark.parametrize(
    "payload",
    [
        {"message": {"content": "not json"}},
        {"message": {"content": json.dumps({"image_kind": "selfie"})}},
        {"message": {"content": json.dumps(_vision().model_dump() | {"extra": 1})}},
        {"message": {"content": json.dumps(_vision().model_dump())}, "done_reason": "length"},
    ],
)
async def test_invalid_vision_answers_are_typed_errors(payload):
    async with respx.mock() as mock:
        mock.post("http://ollama.test:11434/api/chat").mock(return_value=httpx.Response(200, json=payload))
        provider = OllamaVision("http://ollama.test:11434", "qwen3.5:9b", timeout=5)
        with pytest.raises(InvalidOutput):
            await provider.describe(images.png())
        await provider.aclose()


# --------------------------------------------------------------------------- connectors: image references

PAGE = f"""
<html><body>
<div class="tgme_widget_message" data-post="example_channel/101">
  <div class="tgme_widget_message_author"><span>Someone</span></div>
  <a class="tgme_widget_message_photo_wrap blured" href="https://t.me/example_channel/101?single"
     style="width:800px;background-image:url('{CDN}')"></a>
  <div class="tgme_widget_message_text">Screenshot of the defaced portal</div>
  <div class="tgme_widget_message_link_preview">
    <i class="link_preview_image" style="background-image:url('https://news.example/preview.jpg')"></i>
  </div>
  <div class="tgme_widget_message_date"><time datetime="2026-12-01T08:00:00+00:00"></time></div>
</div>
<div class="tgme_widget_message" data-post="example_channel/102">
  <div class="tgme_widget_message_grouped_wrap">
    <a class="tgme_widget_message_photo_wrap" style="background-image:url(&quot;https://cdn1.telesco.pe/file/a1.jpg&quot;)"></a>
    <a class="tgme_widget_message_photo_wrap" style="background-image:url('https://evil.example/file/a2.jpg')"></a>
    <a class="tgme_widget_message_photo_wrap" style="background-image:url('http://cdn2.telesco.pe/file/a3.jpg')"></a>
  </div>
  <i class="tgme_widget_message_video_thumb" style="background-image:url('https://cdn3.telesco.pe/file/thumb.jpg')"></i>
  <div class="tgme_widget_message_date"><time datetime="2026-12-01T09:00:00+00:00"></time></div>
</div>
</body></html>
""".encode()


def test_the_web_preview_yields_telegram_cdn_photo_urls_only():
    first, second = parse_page(PAGE, "example_channel").posts
    assert first.image_urls == (CDN,) and first.has_media
    assert second.image_urls == ("https://cdn1.telesco.pe/file/a1.jpg",)  # foreign, http and video thumb dropped

    observation = build_observation("example_channel", first)
    assert observation.media == [ImageRef(CDN)] and observation.extra == {"has_media": True}


@pytest.mark.parametrize(
    "media",
    [
        [ImageRef("https://news.example/a.jpg")],
        [{"url": CDN}],
        [b"\xff\xd8\xff"],
        [ImageRef(CDN)] * 5,
    ],
)
def test_telegram_observations_never_carry_media_objects_or_foreign_urls(media):
    observation = ReportObservation(external_id="c/1", url="https://t.me/c/1", title="", text="x", media=media)
    with pytest.raises(ValueError, match="media"):
        check_minimal(observation)


def test_mtproto_posts_never_carry_image_urls():
    post = TelegramPost(message_id=5, date=None, text="x", has_media=True, media_sha256=("a" * 64,))
    assert build_observation("example_channel", post).media == []


RSS = b"""<?xml version="1.0"?>
<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/">
<channel><title>t</title>
<item><title>One</title><link>https://news.example/1</link>
  <enclosure url="https://news.example/uploads/1.jpg" type="image/jpeg" length="1000"/>
  <enclosure url="https://news.example/uploads/1.mp3" type="audio/mpeg" length="1000"/>
  <media:content url="https://img.news-cdn.example/1.webp" medium="image"/>
  <media:content url="https://news.example/video.mp4" medium="video" type="video/mp4"/>
</item>
<item><title>Two</title><link>https://news.example/2</link></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>t</title>
<entry><id>urn:1</id><title>One</title><link href="https://news.example/a1"/>
  <link rel="enclosure" type="image/png" href="https://news.example/a1.png"/>
</entry></feed>"""


def test_rss_and_atom_image_enclosures_become_image_refs():
    one, two = parse_feed(RSS)
    assert one.media == [
        ImageRef("https://news.example/uploads/1.jpg"),
        ImageRef("https://img.news-cdn.example/1.webp"),
    ]
    assert two.media == []
    [entry] = parse_feed(ATOM)
    assert entry.media == [ImageRef("https://news.example/a1.png")]


def test_the_article_og_image_is_resolved_against_the_article_url():
    html = b'<html><head><meta property="og:image" content="/uploads/og.jpg#x"></head><body>t</body></html>'
    assert article_image(html, "https://news.example/2026/12/a") == "https://news.example/uploads/og.jpg"
    assert article_image(b"<html><head></head></html>", "https://news.example/a") is None
