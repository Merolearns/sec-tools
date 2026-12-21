"""Tests for passcheck.py. No network, no real passwords — just the math."""

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from passcheck import (charset_size, crack_estimates, deleet, entropy_bits,
                       human_time, load_common_passwords, score_password)


def test_charset_size_lowercase_only():
    assert charset_size("abcd") == 26


def test_charset_size_all_classes():
    assert charset_size("aA1!") == 26 + 26 + 10 + 33


def test_entropy_math():
    # 4 lowercase chars: 4 * log2(26)
    expected = 4 * math.log2(26)
    assert entropy_bits("abcd") == expected


def test_entropy_empty():
    assert entropy_bits("") == 0.0


def test_common_password_detected():
    common = load_common_passwords()
    assert "password" in common
    assert "123456" in common
    result = score_password("password", common)
    assert result["score"] <= 10
    assert any("commonly used" in i for i in result["issues"])


def test_common_password_loader_skips_comment_lines():
    # common_passwords.txt opens with a #-prefixed header; those lines
    # used to load as entries, so the header text itself scored as a
    # commonly used password
    common = load_common_passwords()
    assert "password" in common
    assert not any(entry.startswith("#") for entry in common)
    result = score_password("# common_passwords.txt", common)
    # no longer an exact-list hit (it may still trip the separate
    # embedded-word check for "password", which is correct)
    assert not any("one of the most commonly used" in i
                   for i in result["issues"])
    assert result["score"] > 10


def test_strong_password_scores_high():
    common = load_common_passwords()
    result = score_password("xQ9#mZ2!vLp4@wT", common)
    assert result["score"] >= 80
    assert result["label"] == "strong"


def test_single_repeated_character_capped():
    # "aaaaaaaaaaaa" used to score 46 ("fair"): one repeated character
    # is trivially guessable no matter how long it is
    for pw in ("aaaaaaaaaaaa", "111111111111", " " * 12, "AaAaAaAaAaAa"):
        result = score_password(pw, set())
        assert result["score"] <= 10
        assert result["label"] == "weak"
        assert any("single character repeated" in i for i in result["issues"])


def test_two_character_password_capped():
    # "aaaa1111" used to score 41 ("fair") and "a1a1a1a1a1a1" 51: two
    # different characters is barely better than one repeated character
    # - the keyspace is tiny no matter how long it is
    for pw in ("aaaa1111", "a1a1a1a1a1a1", "abababababab", "121212121212",
               "1111aaaa", "zzzz0000zzzz"):
        result = score_password(pw, set())
        assert result["score"] <= 10
        assert result["label"] == "weak"
        assert any("2 different characters" in i for i in result["issues"])


def test_repeated_pattern_capped():
    # "Ab1!Ab1!Ab1!Ab1!" used to score 86 ("strong"): the repetition
    # check flagged it but never capped the score, and the keyspace
    # cap only fired at 2 different characters or fewer - a tiled
    # pattern has the keyspace of the pattern alone
    for pw in ("Ab1!Ab1!Ab1!Ab1!", "xQ9#xQ9#xQ9#xQ9#",
               "abcabcabcabc", "Ab1!Ab1!Ab1!Ab"):
        result = score_password(pw, set())
        assert result["score"] <= 10
        assert result["label"] == "weak"
        assert any("short pattern repeated" in i for i in result["issues"])


def test_doubled_unit_capped_at_unit_strength():
    # a longer unit repeated is only as strong as one copy - not
    # trivially guessable like a 4-char unit, but the full length
    # must not count twice either
    doubled = score_password("xQ9#mZ2!xQ9#mZ2!", set())
    single = score_password("xQ9#mZ2!", set())
    assert doubled["score"] == single["score"]
    assert doubled["score"] > 10
    assert any("only as strong as the part that repeats" in i
               for i in doubled["issues"])


def test_half_repeated_unit_capped_at_unit_strength():
    # 1.5 copies of a unit must not score above one copy just
    # because the period is longer than half the password
    partial = score_password("Xk9!mQ2#vRXk9!m", set())
    single = score_password("Xk9!mQ2#vR", set())
    assert partial["score"] == single["score"]
    assert any("only as strong as the part that repeats" in i
               for i in partial["issues"])


def test_non_tiled_password_not_pattern_capped():
    # repeated letters alone must not trip the pattern cap - only an
    # exact tiling of a short pattern does
    result = score_password("correcthorsebatterystaple", set())
    assert not any("short pattern" in i for i in result["issues"])
    assert result["score"] > 10


def test_short_password_flagged():
    common = load_common_passwords()
    result = score_password("ab12", common)
    assert result["label"] == "weak"
    assert any("short" in i for i in result["issues"])


def test_short_password_suggests_more_length():
    # short passwords used to get the issue ("too short") with no
    # suggestion attached — every other issue class points at a fix
    common = load_common_passwords()
    result = score_password("ab12", common)
    assert any("12 characters" in s for s in result["suggestions"])
    result = score_password("Ab3#xY9zQw", common)
    assert any("short side" in i for i in result["issues"])
    assert any("12 characters" in s for s in result["suggestions"])


def test_long_password_gets_no_length_suggestion():
    common = load_common_passwords()
    result = score_password("xQ9#mZ2!vLp4@wT", common)
    assert not any("12 characters" in s for s in result["suggestions"])


def test_empty_password():
    result = score_password("", set())
    assert result["score"] == 0
    assert result["label"] == "empty"


def test_variety_suggestion():
    common = load_common_passwords()
    result = score_password("alllowercaseletters", common)
    assert any("variety" in i for i in result["issues"])


def test_deleet_normalizes_leetspeak():
    assert deleet("5up3rm4n") == "superman"
    assert deleet("P455W0RD") == "password"
    assert deleet("plain") == "plain"


def test_leetspeak_variant_of_common_password_detected():
    common = load_common_passwords()
    assert "superman" in common
    assert "5up3rm4n" not in common  # catches it only via normalization
    result = score_password("5up3rm4n", common)
    assert result["score"] <= 10
    assert any("leetspeak" in i for i in result["issues"])


def test_random_password_not_flagged_as_leetspeak():
    common = load_common_passwords()
    result = score_password("xQ9#mZ2!vLp4@wT", common)
    assert not any("leetspeak" in i for i in result["issues"])
    assert result["label"] == "strong"


def test_common_password_with_extras_still_flagged():
    # "password123!" used to score 64 ("good"): the bare word plus a
    # sequence and a symbol is still a leaked password at heart.
    common = load_common_passwords()
    result = score_password("password123!", common)
    assert result["score"] <= 25
    assert result["label"] == "weak"
    assert any("password" in i and "contains" in i for i in result["issues"])


def test_embedded_common_word_flagged():
    common = load_common_passwords()
    assert "dragon" in common
    result = score_password("dragonfly99!", common)
    assert result["score"] <= 25
    assert any("'dragon'" in i for i in result["issues"])


def test_leetspeak_embedded_common_word_flagged():
    # leet form of the word, with extras: "5up3rm4n" + "99!"
    common = load_common_passwords()
    result = score_password("5up3rm4n99!", common)
    assert result["score"] <= 25
    assert any("'superman'" in i for i in result["issues"])


def test_digit_common_password_with_extras_flagged():
    # deleet rewrites digits, so "123456789" can never appear in the
    # normalized string - searching only that form let digit-heavy
    # list entries with extras score "fair" (48) instead of capped.
    common = load_common_passwords()
    assert "123456789" in common
    result = score_password("123456789!", common)
    assert result["score"] <= 25
    assert result["label"] == "weak"
    assert any("'123456789'" in i for i in result["issues"])


def test_short_common_words_do_not_false_positive():
    # short list entries ("solo", "007") must not flag unrelated passwords
    common = load_common_passwords()
    result = score_password("xQ9#mZ2!vLp4@wT", common)
    assert result["label"] == "strong"
    assert not any("contains" in i for i in result["issues"])


def test_human_time_units():
    assert human_time(0.001) == "instantly"
    assert "second" in human_time(45)
    assert "minute" in human_time(120)
    assert "hour" in human_time(7200)
    assert "centur" in human_time(10**12)
    # regression: one century used to render as "~1 centurie"
    assert human_time(100 * 365.25 * 86400) == "~1 century"
    assert human_time(300 * 365.25 * 86400) == "~3 centuries"


def test_crack_estimates_labeled():
    est = crack_estimates("aA1!bB2@cC3#")
    assert len(est) == 2
    # offline GPU should always be faster than throttled online
    assert est["offline (fast hash, one GPU)"] != est["online (throttled login)"]


def test_crack_estimates_very_long_password():
    # a 200-char mixed password used to raise OverflowError: the
    # keyspace (95**200) doesn't fit in a float
    est = crack_estimates("Aa1!" * 50)
    assert len(est) == 2
    for when in est.values():
        assert "10^" in when and "centuries" in when


def test_human_time_huge_value_uses_powers_of_ten():
    # a 200-char lowercase password fits in a float but used to render
    # as a 280-digit count of centuries
    when = human_time(10.0 ** 300)
    assert "10^" in when and "centuries" in when
    # ordinary huge-but-sane values still render as exact counts
    assert human_time(10**12).endswith("centuries")
