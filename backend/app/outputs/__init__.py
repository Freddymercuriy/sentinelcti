"""Module 7 outputs: notification channels (Slack, email, HMAC webhook, syslog CEF, Splunk HEC) and delivery.

* ``messages``: channel-neutral ``Message`` built from an Alert row (or a report / channel test).
* ``channels``: one class per ``CHANNEL_TYPES`` entry with ``validate_config`` (save time, SSRF) and ``send``.
* ``delivery``: ``deliver(notification_id)`` with jittered backoff, sanitized errors, ``dead`` after 6 attempts.
* ``tasks``: ``sentinel.notify.deliver`` and the ``sentinel.notify.sweep`` beat task (the primary path).
"""
