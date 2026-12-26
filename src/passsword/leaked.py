import hashlib
from dataclasses import dataclass
from http import HTTPStatus

import requests

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "passsword-cli"
TIMEOUT_SECONDS = 5
PREFIX_LENGTH = 5


class BreachCheckError(Exception):
    """The leak-checking service could not be queried or returned an error"""


@dataclass(frozen=True)
class LeakResult:
    leaked: bool
    count: int


class PwnedPasswordsChecker:
    def __init__(self, session=None) -> None:
        self._session = requests.Session() if session is None else session

    def _split_hash(self, password: str) -> tuple[str, str]:
        sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

        prefix = sha1_hex[:PREFIX_LENGTH]
        suffix = sha1_hex[PREFIX_LENGTH:]

        return prefix, suffix

    def _fetch_range(self, prefix: str) -> str:
        headers = {"User-Agent": USER_AGENT, "Add-Padding": "true"}

        try:
            response = self._session.get(
                API_URL + prefix, headers=headers, timeout=TIMEOUT_SECONDS
            )
        except requests.exceptions.RequestException as e:
            raise BreachCheckError("Could not reach the Pwned Passwords service") from e

        if response.status_code != HTTPStatus.OK:
            raise BreachCheckError(
                f"Pwned Passwords service returned status {response.status_code}"
            )

        return response.text

    def _find_count(self, suffix: str, body: str) -> int:
        for line in body.splitlines():
            line_suffix, separator, raw_count = line.partition(":")
            if separator == "":
                continue
            if line_suffix.upper() == suffix:
                try:
                    return int(raw_count)
                except ValueError:
                    return 0

        return 0

    def check(self, password: str) -> LeakResult:
        if len(password) == 0:
            raise ValueError("Password cannot be empty")

        prefix, suffix = self._split_hash(password)
        body = self._fetch_range(prefix)
        count = self._find_count(suffix, body)

        return LeakResult(leaked=count > 0, count=count)
