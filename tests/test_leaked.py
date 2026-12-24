import dataclasses
import hashlib

import pytest
import requests

from passsword.leaked import BreachCheckError, LeakResult, PwnedPasswordsChecker

# SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
PASSWORD = "password"
PREFIX = "5BAA6"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
OTHER_SUFFIXES = ("0" * 34 + "1", "F" * 35, "A" * 35)
EXPECTED_URL = "https://api.pwnedpasswords.com/range/5BAA6"


class FakeResponse:
    def __init__(self, text="", status_code=200):
        self.text = text
        self.status_code = status_code


class FakeSession:
    """Stands in for requests.Session: no network, records every call."""

    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "timeout": timeout})
        if self.error is not None:
            raise self.error
        return self.response


def make_body(entries, newline="\r\n"):
    return newline.join(f"{suffix}:{count}" for suffix, count in entries)


def checker_for(body="", status=200, error=None):
    session = FakeSession(FakeResponse(body, status), error)
    return PwnedPasswordsChecker(session=session), session


# --- finding the password in the response ---------------------------------


def test_leaked_password_is_reported_with_its_count():
    body = make_body([(OTHER_SUFFIXES[0], 3), (SUFFIX, 42), (OTHER_SUFFIXES[1], 7)])
    checker, _ = checker_for(body)
    result = checker.check(PASSWORD)
    assert result == LeakResult(leaked=True, count=42)


def test_password_missing_from_the_response_is_not_leaked():
    body = make_body([(OTHER_SUFFIXES[0], 3), (OTHER_SUFFIXES[1], 7)])
    checker, _ = checker_for(body)
    result = checker.check(PASSWORD)
    assert result == LeakResult(leaked=False, count=0)


def test_empty_response_body_is_not_leaked():
    checker, _ = checker_for("")
    assert checker.check(PASSWORD).leaked is False


def test_padding_entries_with_count_zero_are_discarded():
    # With Add-Padding the service adds fake entries whose count is 0.
    checker, _ = checker_for(make_body([(SUFFIX, 0)]))
    result = checker.check(PASSWORD)
    assert result.leaked is False
    assert result.count == 0


def test_suffix_match_ignores_case():
    checker, _ = checker_for(make_body([(SUFFIX.lower(), 5)]))
    assert checker.check(PASSWORD).count == 5


@pytest.mark.parametrize("newline", ["\r\n", "\n"])
def test_both_line_endings_work(newline):
    body = make_body([(OTHER_SUFFIXES[0], 1), (SUFFIX, 9)], newline=newline)
    checker, _ = checker_for(body)
    assert checker.check(PASSWORD).count == 9


def test_malformed_lines_are_ignored():
    body = "\r\n\r\nthis line has no separator\r\n" + f"{SUFFIX}:11\r\n"
    checker, _ = checker_for(body)
    assert checker.check(PASSWORD).count == 11


def test_non_ascii_password_is_hashed_as_utf8():
    password = "açaí"
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    checker, session = checker_for(make_body([(sha1[5:], 8)]))
    assert checker.check(password).count == 8
    assert session.calls[0]["url"].endswith(sha1[:5])


# --- what is sent to the service (privacy) --------------------------------


def test_only_the_five_character_prefix_is_requested():
    checker, session = checker_for(make_body([(SUFFIX, 1)]))
    checker.check(PASSWORD)
    assert len(session.calls) == 1
    assert session.calls[0]["url"] == EXPECTED_URL


def test_password_and_rest_of_hash_are_never_sent():
    # A unique password: "password" itself appears in the service's host name.
    secret = "zq9-secret-xyz"
    sha1 = hashlib.sha1(secret.encode("utf-8")).hexdigest().upper()
    checker, session = checker_for("")
    checker.check(secret)
    sent = str(session.calls[0])
    assert secret not in sent
    assert sha1[5:] not in sent
    assert sha1[5:].lower() not in sent
    assert sha1 not in sent


def test_request_asks_for_padding_and_identifies_the_app():
    checker, session = checker_for(make_body([(SUFFIX, 1)]))
    checker.check(PASSWORD)
    headers = {k.lower(): v for k, v in session.calls[0]["headers"].items()}
    assert headers["add-padding"] == "true"
    assert headers["user-agent"]


def test_request_has_a_timeout():
    checker, session = checker_for(make_body([(SUFFIX, 1)]))
    checker.check(PASSWORD)
    timeout = session.calls[0]["timeout"]
    assert timeout is not None
    assert timeout > 0


# --- errors ---------------------------------------------------------------


@pytest.mark.parametrize("status", [403, 404, 429, 500, 503])
def test_bad_status_raises_breach_check_error(status):
    checker, _ = checker_for("", status=status)
    with pytest.raises(BreachCheckError):
        checker.check(PASSWORD)


@pytest.mark.parametrize(
    "error",
    [
        requests.exceptions.ConnectionError(),
        requests.exceptions.Timeout(),
        requests.exceptions.RequestException(),
    ],
)
def test_network_failure_raises_breach_check_error(error):
    checker, _ = checker_for(error=error)
    with pytest.raises(BreachCheckError):
        checker.check(PASSWORD)


def test_original_network_error_is_kept_as_the_cause():
    original = requests.exceptions.ConnectionError("boom")
    checker, _ = checker_for(error=original)
    with pytest.raises(BreachCheckError) as caught:
        checker.check(PASSWORD)
    assert caught.value.__cause__ is original


def test_error_messages_never_contain_the_password():
    secret = "zq9-secret-xyz"
    checker, _ = checker_for(error=requests.exceptions.ConnectionError())
    with pytest.raises(BreachCheckError) as caught:
        checker.check(secret)
    assert secret not in str(caught.value)


def test_empty_password_raises_value_error_without_any_request():
    checker, session = checker_for(make_body([(SUFFIX, 1)]))
    with pytest.raises(ValueError):
        checker.check("")
    assert session.calls == []


# --- result and construction ----------------------------------------------


def test_result_is_immutable():
    checker, _ = checker_for(make_body([(SUFFIX, 1)]))
    result = checker.check(PASSWORD)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.leaked = False


def test_checker_can_be_created_without_arguments():
    assert PwnedPasswordsChecker() is not None
