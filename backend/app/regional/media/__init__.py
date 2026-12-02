"""Module 8, stage 5: analysis of images attached to published reports (off by default).

Flow (``regional_settings.media.enabled`` must be on; the vision LLM is the second switch ``vision_enabled``):

1. Connectors name image URLs (``policy.ImageRef``): ``telegram_web`` photos from the t.me/s page (Telegram CDN
   hosts only), ``rss`` enclosures and the ``html`` article's ``og:image`` (the source's own or ``allowed_hosts``
   hosts only). The report sink keeps at most 4 of them on the item (``regional_items.media_urls``) while media
   analysis is on. MTProto media and onion images are never fetched.
2. Once the pipeline has kept the item (relevant or needs review), ``intake`` (task ``sentinel.media.intake``, media
   worker) claims the URLs, fetches each through the host-pinned fetcher (5 MB cap; JPEG, PNG and WebP by
   Content-Type *and* magic bytes; no trailing data or appended archive), dedupes by sha256 and puts the file in the
   quarantine volume.
3. ``process`` (task ``sentinel.media.process``) re-encodes it to a metadata-free PNG in a child process under
   rlimits (``decode``/``sandbox``), deletes the original, runs Tesseract (``ocr``), masks the text, runs the
   personal-document detector (``detect``) and, only when allowed, the vision LLM (``vision``).
4. ``purge`` deletes quarantined files at their deadline (7 days at most) and any file no row refers to.

Images are never shown or served; the API returns derived, masked fields only.
"""
