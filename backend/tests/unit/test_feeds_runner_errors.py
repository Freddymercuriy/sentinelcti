from app.feeds.locks import lock_key
from app.feeds.runner import RunOutcome, sanitize_error
from app.models.intel import FEED_KEYS


def test_error_keeps_type_and_message_but_drops_query_strings_and_the_key():
    exc = RuntimeError(
        "fetch failed for https://urlhaus-api.abuse.ch/v1/urls/recent/?auth-key=SECRETKEY123&limit=5 using SECRETKEY123"
    )
    error = sanitize_error(exc, secrets=["SECRETKEY123"])
    assert error.startswith("RuntimeError: fetch failed for https://urlhaus-api.abuse.ch/v1/urls/recent/")
    assert "SECRETKEY123" not in error
    assert "auth-key" not in error and "limit=5" not in error
    assert "[REDACTED]" in error


def test_key_inside_a_url_path_and_url_encoded_forms_are_scrubbed():
    exc = ValueError(
        "bad response from https://feeds.example.test/api/k3y+with/slash=/export.json?x=1 (k3y%2Bwith%2Fslash%3D)"
    )
    error = sanitize_error(exc, secrets=["k3y+with/slash="])
    assert "k3y+with/slash=" not in error and "k3y%2Bwith%2Fslash%3D" not in error
    assert error.startswith("ValueError: bad response from https://feeds.example.test/api/[REDACTED]/export.json")


def test_error_is_single_line_and_capped_at_500_chars():
    error = sanitize_error(RuntimeError("line one\nline two " + "x" * 5000), secrets=[None, ""])
    assert len(error) <= 500
    assert "\n" not in error and error.startswith("RuntimeError: line one line two")


def test_error_without_message_is_just_the_type():
    assert sanitize_error(TimeoutError(), secrets=[]) == "TimeoutError"


def test_lock_keys_are_distinct_int4_values_per_source():
    keys = [lock_key(k) for k in FEED_KEYS]
    assert len(set(keys)) == len(FEED_KEYS)
    assert all(-(2**31) <= k < 2**31 for k in keys)
    assert lock_key("nvd") == lock_key("nvd")


def test_run_outcome_is_json_friendly():
    outcome = RunOutcome(source_key="nvd", status="locked")
    assert outcome.as_dict() == {
        "source_key": "nvd",
        "status": "locked",
        "run_id": None,
        "fetched": 0,
        "created": 0,
        "updated": 0,
        "rejected": 0,
        "allowlisted": 0,
        "error": None,
    }
