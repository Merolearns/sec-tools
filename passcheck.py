#!/usr/bin/env python3
"""passcheck: password strength analyzer. 100% local, nothing leaves your machine."""

import argparse
import getpass
import math
import os
import sys

COMMON_PASSWORDS_FILE = os.path.join(os.path.dirname(__file__),
                                      "common_passwords.txt")

# rough guess rates for crack-time estimates — labeled as rough on purpose
GUESS_RATES = {
    "online (throttled login)": 10,
    "offline (fast hash, one GPU)": 10_000_000_000,
}

SYMBOLS = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ")


def load_common_passwords():
    try:
        with open(COMMON_PASSWORDS_FILE) as f:
            # the file's header is #-prefixed comments - without this
            # skip they loaded as "passwords" too, so the comment text
            # itself scored as a commonly used password
            return {line.strip().lower() for line in f
                    if line.strip() and not line.lstrip().startswith("#")}
    except OSError:
        return set()  # list missing: skip the check, don't crash


# common leetspeak substitutions, so "superman" catches "5up3rm4n"
LEETSPEAK = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "@": "a", "$": "s",
    "!": "i", "+": "t", "|": "l",
}


def deleet(password):
    """Undo common leetspeak substitutions. Not exact — 'p@ssw0rd'
    normalizes to 'password', which is close enough for this check."""
    return "".join(LEETSPEAK.get(c, c) for c in password.lower())


def charset_size(password):
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in SYMBOLS for c in password):
        size += 33
    # anything else (unicode etc.) — be generous
    if any(not (c.islower() or c.isupper() or c.isdigit() or c in SYMBOLS)
           for c in password):
        size += 100
    return size


def entropy_bits(password):
    """Shannon-style estimate: length * log2(charset). Upper bound, really."""
    size = charset_size(password)
    if size == 0:
        return 0.0
    return len(password) * math.log2(size)


def human_time(seconds):
    if seconds < 1:
        return "instantly"
    # (singular, plural, seconds per unit) — "centuries" does not
    # pluralize by chopping a letter, so keep both forms explicitly
    units = [("century", "centuries", 100 * 365.25 * 86400),
             ("year", "years", 365.25 * 86400),
             ("day", "days", 86400),
             ("hour", "hours", 3600),
             ("minute", "minutes", 60),
             ("second", "seconds", 1)]
    for singular, plural, length in units:
        if seconds >= length:
            value = seconds / length
            if value >= 1e15:
                # beyond a quadrillion of the biggest unit the exact
                # digits are noise — powers of ten say the same thing
                exponent = math.log10(value)
                return f"~10^{exponent:.0f} {plural}"
            # singular for ~1 of the unit
            label = singular if abs(value - 1) < 0.05 else plural
            return f"~{value:,.0f} {label}"
    return "instantly"


def score_password(password, common):
    issues = []
    suggestions = []

    if not password:
        return {"score": 0, "label": "empty", "entropy": 0.0,
                "issues": ["password is empty"],
                "suggestions": ["use a password manager and generate one"]}

    lowered = password.lower()
    normalized = deleet(password)
    leeted = lowered != normalized
    exact_common = lowered in common or normalized in common
    # A common password with extras bolted on ("password123!", "dragonfly")
    # is barely better than the bare word: attackers try those first too.
    # Only words of 6+ letters count, so short entries like "solo" or
    # "007" can't false-positive inside an unrelated password. Longest
    # match wins, so the message names the most specific word found.
    # Search the lowered form too: deleet rewrites digits and symbols,
    # so a digit-heavy entry like "123456789" could never appear in
    # the normalized string and would slip past with extras bolted on.
    embedded = None
    if not exact_common:
        embedded = max(
            (word for word in common
             if len(word) >= 6 and (word in normalized
                                     or word in lowered)),
            key=len, default=None)
    if exact_common:
        if leeted and lowered not in common:
            issues.append("looks like a leetspeak variant of a commonly used "
                          "password — attackers normalize for this too")
        else:
            issues.append("this is one of the most commonly used passwords — "
                          "attackers try it first")
        suggestions.append("pick something that isn't on every leaked list")
    elif embedded:
        issues.append(f"contains the commonly used password {embedded!r} — "
                      "attackers try the bare word plus digits and symbols")
        suggestions.append("pick something that isn't built on a leaked "
                           "password")

    length = len(password)
    if length < 8:
        issues.append(f"too short ({length} chars)")
        suggestions.append("aim for at least 12 characters — length is the "
                           "biggest win")
    elif length < 12:
        issues.append("on the short side")
        suggestions.append("aim for at least 12 characters — length is the "
                           "biggest win")

    variety = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in SYMBOLS for c in password),
    ])
    if variety < 3:
        issues.append("low character variety")
        missing = []
        if not any(c.islower() for c in password):
            missing.append("lowercase")
        if not any(c.isupper() for c in password):
            missing.append("uppercase")
        if not any(c.isdigit() for c in password):
            missing.append("digits")
        if not any(c in SYMBOLS for c in password):
            missing.append("symbols")
        suggestions.append("mix in " + ", ".join(missing))

    # naive repetition check
    single_char = len(set(lowered)) == 1
    # a short pattern tiled to fill the password ("Ab1!Ab1!Ab1!") has
    # the keyspace of the pattern alone, whatever the length - find
    # the smallest period that tiles it (a partial final repeat
    # still counts, as long as at least half of it is there - a
    # unit repeated 1.5x is no stronger than one copy)
    pattern_len = next(
        (p for p in range(1, (2 * length) // 3 + 1)
         if all(lowered[i] == lowered[i % p] for i in range(length))),
        None,
    )
    if single_char:
        issues.append("password is a single character repeated — "
                      "trivially guessable")
    elif len(set(lowered)) <= 2:
        issues.append("only 2 different characters — trivially guessable")
    elif pattern_len and pattern_len <= 4:
        issues.append("a short pattern repeated — trivially guessable")
    elif pattern_len:
        issues.append("a repeated pattern — only as strong as the part "
                      "that repeats")
    elif len(set(lowered)) < length / 2:
        issues.append("lots of repeated characters")

    # keyboard-walk-ish sequences
    seqs = ["123", "abc", "qwe", "asd", "zxc", "987", "321"]
    if any(s in lowered for s in seqs):
        issues.append("contains a common sequence")
        suggestions.append("avoid keyboard patterns and counting sequences")

    if length >= 12 and not issues:
        suggestions.append("looks solid — a password manager + MFA is still "
                           "the real win")

    entropy = entropy_bits(password)

    # score out of 100, deliberately simple
    score = 0
    score += min(length, 20) * 2.5            # up to 50 for length
    score += variety * 7.5                    # up to 30 for variety
    score += min(entropy / 128 * 20, 20)      # up to 20 for entropy
    # two different characters at most ("aaaa1111", "a1a1a1a1a1a1") is
    # barely better than one repeated character - the keyspace is tiny
    # whatever the length, so cap it the same way
    if exact_common or len(set(lowered)) <= 2:
        score = min(score, 10)
    if pattern_len:
        # a tiled pattern has the keyspace of one copy, not the full
        # length - "Ab1!Ab1!Ab1!" used to score 86 ("strong") because
        # the repetition check only added an issue. A unit of 4 chars
        # or fewer is trivially guessable; a longer unit caps at
        # what that unit alone would score under this same formula
        if pattern_len <= 4:
            score = min(score, 10)
        else:
            unit = password[:pattern_len]
            unit_variety = sum([
                any(c.islower() for c in unit),
                any(c.isupper() for c in unit),
                any(c.isdigit() for c in unit),
                any(c in SYMBOLS for c in unit),
            ])
            unit_score = (min(pattern_len, 20) * 2.5
                          + unit_variety * 7.5
                          + min(entropy_bits(unit) / 128 * 20, 20))
            score = min(score, unit_score)
    if embedded:
        score = min(score, 25)
    score = max(0, min(100, round(score)))

    if score < 30:
        label = "weak"
    elif score < 60:
        label = "fair"
    elif score < 80:
        label = "good"
    else:
        label = "strong"

    return {"score": score, "label": label, "entropy": entropy,
            "issues": issues, "suggestions": suggestions}


def crack_estimates(password):
    """Rough brute-force times. Assumes random password — real attackers
    are smarter (dictionaries, patterns), so treat these as optimistic."""
    size = charset_size(password)
    combos = size ** len(password) if size else 0
    out = {}
    for name, rate in GUESS_RATES.items():
        if not combos:
            out[name] = "instantly"
            continue
        try:
            # average case: half the keyspace
            out[name] = human_time(combos / 2 / rate)
        except OverflowError:
            # very long password: the keyspace doesn't fit in a float,
            # so the /passcheck page used to 500 on it. Work in log
            # space and report the time in powers of ten centuries.
            log10_centuries = (len(password) * math.log10(size)
                               - math.log10(2 * rate)
                               - math.log10(100 * 365.25 * 86400))
            out[name] = f"~10^{log10_centuries:.0f} centuries"
    return out


def main():
    parser = argparse.ArgumentParser(
        description="passcheck: analyze password strength locally "
                    "(nothing is sent anywhere)")
    parser.add_argument("--password",
                        help="password to check (visible in shell history — "
                             "prefer the interactive prompt)")
    args = parser.parse_args()

    if args.password is not None:
        password = args.password
    else:
        try:
            password = getpass.getpass("password to check: ")
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(1)

    common = load_common_passwords()
    result = score_password(password, common)

    print(f"\nscore: {result['score']}/100 ({result['label']})")
    print(f"entropy: ~{result['entropy']:.1f} bits (rough estimate)")
    print("\nestimated brute-force time (rough, assumes random password):")
    for name, when in crack_estimates(password).items():
        print(f"  {name}: {when}")
    if result["issues"]:
        print("\nissues:")
        for issue in result["issues"]:
            print(f"  - {issue}")
    if result["suggestions"]:
        print("\nsuggestions:")
        for s in result["suggestions"]:
            print(f"  - {s}")
    print()


if __name__ == "__main__":
    main()
