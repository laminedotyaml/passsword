import dataclasses
import math

import pytest

from passsword.common_passwords import COMMON_PASSWORDS
from passsword.evaluate import (
    MIN_ENTROPY_MEDIUM,
    MIN_ENTROPY_STRONG,
    MIN_LENGTH_MEDIUM,
    MIN_LENGTH_STRONG,
    Assessment,
    PasswordEvaluator,
)
from passsword.levels import Level

# Words the evaluator must use in its reasons (see the step-by-step guides).
MISSING_KIND_WORDS = ("uppercase", "number", "symbol")
BITS_WORD = "bits"
COMMON_WORD = "common"
PREDICTABLE_WORD = "predictable"

# Random-looking passwords: no repeated characters, no neighbours in a row
# (like "ab" or "21"), so the evaluator sees nothing predictable in them.
RANDOM_12 = "k3m9x2p7w4q8"  # letters + digits, 12 characters
RANDOM_8 = "k3m9x2p7"  # same style, 8 characters


@pytest.fixture
def evaluator():
    return PasswordEvaluator()


def make_password(length):
    """Password with exactly `length` characters, mixing letters and digits.

    "a1a1..." has no repetitions and no sequences. For length 1 it is just
    "a" (one kind). That's fine: it is WEAK anyway.
    """
    return ("a1" * length)[:length]


def reasons_text(assessment):
    return " ".join(assessment.reasons)


# --- thresholds -------------------------------------------------------------


def test_entropy_thresholds_are_ordered():
    assert 0 < MIN_ENTROPY_MEDIUM < MIN_ENTROPY_STRONG


# --- level by length (still holds with every layer) ------------------------


@pytest.mark.parametrize(
    ("length", "expected"),
    [
        (1, Level.WEAK),
        (MIN_LENGTH_MEDIUM - 1, Level.WEAK),
        (MIN_LENGTH_MEDIUM, Level.MEDIUM),
        (MIN_LENGTH_STRONG - 1, Level.MEDIUM),
        (MIN_LENGTH_STRONG, Level.STRONG),
        (30, Level.STRONG),
    ],
)
def test_level_by_length(evaluator, length, expected):
    assessment = evaluator.evaluate(make_password(length))
    assert assessment.level == expected


# --- level by content: entropy + length floor ------------------------------


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("abc", Level.WEAK),  # short (and a sequence)
        ("Kq7!", Level.WEAK),  # 4 kinds, but only 4 characters
        ("k3m9x2p7", Level.MEDIUM),  # 8 chars, 2 kinds: ~41 bits
        ("123456789012", Level.WEAK),  # a sequence
        ("açaíaçaíaçaí", Level.MEDIUM),  # accented letters count as lowercase
        (RANDOM_12, Level.STRONG),  # 12 chars, 2 kinds: ~62 bits
        ("kqmxpwzbvnj ", Level.STRONG),  # a space counts as a symbol
        ("qzxwvbnmplkjhgfdsatrewyuiopoiu", Level.STRONG),  # 30 lowercase
        ("Zq7$kP!", Level.WEAK),  # high entropy, but 7 chars (length floor)
        ("Zq7$kP!m2#X", Level.MEDIUM),  # 11 chars: length floor caps at MEDIUM
        ("Zq7$kP!m2#Xw", Level.STRONG),  # 12 chars, 4 kinds
    ],
)
def test_level_by_content(evaluator, password, expected):
    assessment = evaluator.evaluate(password)
    assert assessment.level == expected


@pytest.mark.parametrize("length", [1, 3, MIN_LENGTH_MEDIUM, MIN_LENGTH_STRONG, 30])
def test_more_kinds_never_lower_the_level(evaluator, length):
    one_kind = evaluator.evaluate("a" * length)
    two_kinds = evaluator.evaluate(make_password(length))
    assert one_kind.level <= two_kinds.level


# --- common passwords (layer 4) --------------------------------------------


def test_common_passwords_list():
    assert isinstance(COMMON_PASSWORDS, frozenset)
    assert len(COMMON_PASSWORDS) >= 30
    assert all(entry == entry.lower() for entry in COMMON_PASSWORDS)


@pytest.mark.parametrize(
    "password",
    [
        "password",  # exact entry
        "PASSWORD",  # case does not matter
        "Password123!",  # common word + trailing digits/symbols (~78 bits!)
        "1qaz2wsx3edc",  # long exact entry (~62 bits by entropy alone)
        "Dragon2024!!",  # common word + trailing digits/symbols
        "Senha123@@@@",  # same idea, in Portuguese
    ],
)
def test_common_passwords_are_always_weak(evaluator, password):
    assert evaluator.evaluate(password).level == Level.WEAK


@pytest.mark.parametrize("password", ["password", "Password123!", "1qaz2wsx3edc"])
def test_common_password_reason_mentions_common(evaluator, password):
    assert COMMON_WORD in reasons_text(evaluator.evaluate(password))


def test_containing_a_common_word_is_not_enough(evaluator):
    # Only the whole password (or the part before trailing digits/symbols)
    # is compared, never a piece in the middle or at the start.
    assert evaluator.evaluate("mypassword7391").level == Level.STRONG


@pytest.mark.parametrize(
    "password",
    [RANDOM_12, "a1a1a1a1a1a1", "mypassword7391", "aaaaaaaaaaaa"],
)
def test_uncommon_passwords_are_not_flagged(evaluator, password):
    assert COMMON_WORD not in reasons_text(evaluator.evaluate(password))


# --- predictable characters (layer 5) --------------------------------------


@pytest.mark.parametrize(
    "password",
    [
        "aaaaaaaaaaaa",  # 12 repeated letters
        "!!!!!!!!!!!!",  # 12 repeated symbols (~60 bits before layer 5)
        "abcdefghijkl",  # ascending sequence
        "ABCDEFGHIJKL",  # ascending sequence, uppercase
        "zyxwvutsrqpo",  # descending sequence
        "aAaAaAaAaAaA",  # case does not hide a repetition
        "abcdefghijk1",  # sequence plus one different character
    ],
)
def test_repetitions_and_sequences_are_weak(evaluator, password):
    assert evaluator.evaluate(password).level == Level.WEAK


def test_a_few_predictable_characters_do_not_ruin_a_long_password(evaluator):
    assessment = evaluator.evaluate("aaaaaaK3m9x2p7w4q8z1v5")
    assert assessment.level == Level.STRONG


def test_repeating_the_last_character_adds_no_entropy(evaluator):
    base = evaluator.evaluate("kqmxpw")
    longer = evaluator.evaluate("kqmxpwwwww")
    assert longer.entropy == pytest.approx(base.entropy)


def test_continuing_a_sequence_adds_no_entropy(evaluator):
    base = evaluator.evaluate("kq")
    longer = evaluator.evaluate("kqrst")  # q -> r -> s -> t
    assert longer.entropy == pytest.approx(base.entropy)


@pytest.mark.parametrize("password", ["aaaaaaaaaaaa", "abcdefghijkl", "!!!!!!!!!!!!"])
def test_predictable_reason_is_mentioned(evaluator, password):
    assert PREDICTABLE_WORD in reasons_text(evaluator.evaluate(password))


@pytest.mark.parametrize("password", [RANDOM_8, RANDOM_12, "Zq7$kP!"])
def test_no_predictable_reason_without_patterns(evaluator, password):
    assert PREDICTABLE_WORD not in reasons_text(evaluator.evaluate(password))


# --- entropy value ----------------------------------------------------------


@pytest.mark.parametrize(
    ("password", "expected_bits"),
    [
        ("kqmxpwzbvn", 10 * math.log2(26)),  # lowercase only
        ("135792", 6 * math.log2(10)),  # digits only
        ("Kq7", 3 * math.log2(26 + 26 + 10)),  # upper + lower + digits
        ("a1", 2 * math.log2(26 + 10)),  # lower + digits
        ("çãé", 3 * math.log2(26)),  # accented letters are lowercase
    ],
)
def test_entropy_value(evaluator, password, expected_bits):
    assessment = evaluator.evaluate(password)
    assert assessment.entropy == pytest.approx(expected_bits)


def test_entropy_is_a_positive_float(evaluator):
    entropy = evaluator.evaluate("abcdefgh").entropy
    assert isinstance(entropy, float)
    assert entropy > 0


@pytest.mark.parametrize("length", [1, 2, 5, 11, 29])
def test_entropy_grows_with_length(evaluator, length):
    shorter = evaluator.evaluate(make_password(length))
    longer = evaluator.evaluate(make_password(length + 1))
    assert longer.entropy > shorter.entropy


# --- reasons ---------------------------------------------------------------


def test_reasons_mention_bits_and_missing_kinds_when_entropy_is_not_strong(
    evaluator,
):
    text = reasons_text(evaluator.evaluate(RANDOM_8))
    assert BITS_WORD in text
    assert any(word in text for word in MISSING_KIND_WORDS)


@pytest.mark.parametrize(
    "password",
    [RANDOM_12, "qzxwvbnmplkjhgfdsatrewyuiopoiu"],
)
def test_strong_passwords_have_no_bits_or_missing_kind_reasons(evaluator, password):
    text = reasons_text(evaluator.evaluate(password))
    assert text  # there is always at least the "strong" sentence
    assert BITS_WORD not in text
    assert not any(word in text for word in MISSING_KIND_WORDS)


@pytest.mark.parametrize("length", [3, MIN_LENGTH_MEDIUM, MIN_LENGTH_STRONG])
def test_reasons_is_a_non_empty_tuple(evaluator, length):
    assessment = evaluator.evaluate(make_password(length))
    assert isinstance(assessment.reasons, tuple)
    assert len(assessment.reasons) >= 1
    assert all(isinstance(reason, str) for reason in assessment.reasons)


@pytest.mark.parametrize("length", [3, MIN_LENGTH_MEDIUM + 1])
def test_weak_and_medium_reasons_mention_the_length(evaluator, length):
    # Assumes the length reason includes the password length (it does today).
    assessment = evaluator.evaluate(make_password(length))
    assert str(length) in reasons_text(assessment)


# --- result shape -----------------------------------------------------------


def test_returns_an_assessment(evaluator):
    assert isinstance(evaluator.evaluate("abcdefgh"), Assessment)


def test_assessment_is_immutable(evaluator):
    assessment = evaluator.evaluate("abcdefgh")
    with pytest.raises(dataclasses.FrozenInstanceError):
        assessment.level = Level.STRONG


# --- errors -----------------------------------------------------------------


def test_empty_password_raises(evaluator):
    with pytest.raises(ValueError):
        evaluator.evaluate("")


# --- levels and evaluator behavior -----------------------------------------


def test_levels_are_ordered():
    assert Level.WEAK < Level.MEDIUM < Level.STRONG


def test_evaluator_keeps_no_state_between_calls(evaluator):
    first = evaluator.evaluate(make_password(MIN_LENGTH_STRONG))
    second = evaluator.evaluate("a")
    assert first.level == Level.STRONG
    assert second.level == Level.WEAK
