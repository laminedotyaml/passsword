import math
import string
from dataclasses import dataclass

from passsword.common_passwords import COMMON_PASSWORDS
from passsword.levels import Level

MIN_LENGTH_MEDIUM = 8
MIN_LENGTH_STRONG = 12
ALL_KINDS = ("uppercase", "lowercase", "number", "symbol")
MIN_ENTROPY_MEDIUM = 40
MIN_ENTROPY_STRONG = 60
# below 40 is weak, from 60 onwards, it is strong
POOL_SIZES = {"uppercase": 26, "lowercase": 26, "number": 10, "symbol": 33}
# 33 is the total of the punctuation ASCII(32) plus the space
# accented letters are treated as lowercase and are an approximation

TRAILING_CHARS = string.digits + string.punctuation


@dataclass(frozen=True)
class Assessment:
    level: Level
    entropy: float
    reasons: tuple[str, ...]


class PasswordEvaluator:
    def evaluate(self, password: str) -> Assessment:
        if len(password) == 0:
            raise ValueError("Password cannot be empty")

        reasons = []
        length = len(password)
        length_level = self._level_by_length(length)
        kinds = self._kinds_present(password)
        predictable = self._predictable_count(password)
        entropy = self._entropy(length - predictable, kinds)
        entropy_level = self._level_by_entropy(entropy)
        common = self._is_common(password)
        common_level = Level.WEAK if common else Level.STRONG
        level = min(common_level, length_level, entropy_level)

        if common:
            reasons.append("This is a very common password, easy to guess")

        if length_level == Level.WEAK:
            reasons.append(
                f"Length is {length}; {MIN_LENGTH_MEDIUM} is the recommended length for the medium password"
            )
        elif length_level == Level.MEDIUM:
            reasons.append(
                f"Length {length}; {MIN_LENGTH_STRONG} or more is recommended for a strong password"
            )

        if entropy_level < Level.STRONG:
            missing = []
            for kind in ALL_KINDS:
                if kind not in kinds:
                    missing.append(kind)
            missing_text = ", ".join(missing)
            reasons.append(
                f"Estimated entropy: {entropy:.1f} bits and recommended minimum {MIN_ENTROPY_STRONG} bits"
            )
            if missing:
                reasons.append(f"consider adding: {missing_text}")
            if predictable > 0:
                reasons.append(f"{predictable} of {length} characters are predictable")

        if not reasons:
            reasons.append("The password is strong")

        return Assessment(
            level=level,
            entropy=entropy,
            reasons=tuple(reasons),
        )

    def _level_by_length(self, length: int) -> Level:
        if length < MIN_LENGTH_MEDIUM:
            return Level.WEAK
        elif length < MIN_LENGTH_STRONG:
            return Level.MEDIUM
        else:
            return Level.STRONG

    def _kinds_present(self, password: str) -> set[str]:
        kind_set = set()

        for p in password:
            if p.isupper():
                kind_set.add("uppercase")
            elif p.islower():
                kind_set.add("lowercase")
            elif p.isdigit():
                kind_set.add("number")
            else:
                kind_set.add("symbol")

        return kind_set

    def _entropy(self, length: int, kinds: set[str]) -> float:
        universe = 0

        for kind in kinds:
            universe += POOL_SIZES[kind]

        return length * math.log2(universe)

    def _level_by_entropy(self, entropy: float) -> Level:
        if entropy < MIN_ENTROPY_MEDIUM:
            return Level.WEAK
        elif entropy < MIN_ENTROPY_STRONG:
            return Level.MEDIUM
        else:
            return Level.STRONG

    def _is_common(self, password: str) -> bool:
        password_lower = password.lower()
        base = password_lower.rstrip(TRAILING_CHARS)

        return base in COMMON_PASSWORDS or password_lower in COMMON_PASSWORDS

    def _predictable_count(self, password: str) -> int:
        count = 0

        for i in range(1, len(password)):
            if (
                password[i - 1].lower() == password[i].lower()
                or (password[i - 1].isalnum() and password[i].isalnum())
                and abs(ord(password[i - 1].lower()) - ord(password[i].lower())) == 1
            ):
                count += 1

        return count
