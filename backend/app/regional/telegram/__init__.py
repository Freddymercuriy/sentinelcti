"""Reading Telegram for Module 8 (stage 4): read-only, public channels only, no profiling.

* ``web``: parser of the public web preview ``https://t.me/s/<username>`` (connector ``telegram_web``, no account);
* ``allowlist`` + ``client``: a Telethon client wrapped behind a request allowlist (connector ``telegram_mtproto``,
  a dedicated account whose StringSession is stored Vault-encrypted as integration ``telegram_session``);
* ``observe``: the only place that turns a Telegram post into a ``ReportObservation``; it reads the channel username,
  message id, date, text and attachment metadata hashes, nothing else (no authors, forwards, replies, reactions,
  views);
* ``login``: the owner's interactive ``python -m app.cli telegram-login`` / ``telegram-logout``.
"""
