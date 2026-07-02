"""
Password Generator & Suggestion Engine
=======================================
Generates strong passwords and memorable passphrases.
"""

import random
import string
import secrets
from typing import List


# ─── Word list for passphrases ────────────────────────────────────────────────
WORDLIST = [
    "apple", "brave", "cloud", "dance", "eagle", "flame", "grape", "happy",
    "ivory", "joker", "kneel", "lemon", "mango", "noble", "ocean", "piano",
    "queen", "river", "storm", "tiger", "ultra", "vivid", "whale", "xenon",
    "yacht", "zebra", "amber", "blaze", "crisp", "dwarf", "ember", "frost",
    "gloom", "hyper", "inner", "jewel", "karma", "lunar", "magic", "ninja",
    "optic", "pixel", "quest", "raven", "solar", "toxic", "umbra", "vapor",
    "wrath", "xylem", "yearn", "zonal", "atlas", "blade", "crane", "delta",
    "earth", "forge", "ghost", "haste", "input", "judge", "knife", "laser",
    "maple", "nexus", "orbit", "prism", "quark", "radar", "sigma", "titan",
    "ultra", "vista", "witch", "xeric", "yield", "zesty", "alpha", "bravo",
    "cobra", "disco", "epoch", "foyer", "gamma", "helix", "ionic", "joust",
    "kudos", "lyric", "metro", "nymph", "ozone", "pulse", "quota", "rusty",
    "scope", "thorn", "union", "vault", "wired", "xylol", "youth", "zircon",
    "agile", "berry", "chess", "depth", "elite", "fused", "grail", "hydra",
    "irony", "jelly", "kinky", "lotus", "mocha", "north", "otter", "peace",
    "quick", "rebel", "saint", "turbo", "unity", "video", "waste", "xenial",
    "yarns", "zones",
]

SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:,.<>?"


def generate_strong(length: int = 16, include_special: bool = True) -> str:
    """Cryptographically secure random password."""
    chars = string.ascii_letters + string.digits
    if include_special:
        chars += SPECIAL_CHARS

    while True:
        password = "".join(secrets.choice(chars) for _ in range(length))
        # Ensure at least one of each required type
        has_upper   = any(c in string.ascii_uppercase for c in password)
        has_lower   = any(c in string.ascii_lowercase for c in password)
        has_digit   = any(c in string.digits for c in password)
        has_special = any(c in SPECIAL_CHARS for c in password) if include_special else True
        if has_upper and has_lower and has_digit and has_special:
            return password


def generate_passphrase(num_words: int = 4, separator: str = "-") -> str:
    """Diceware-style passphrase from wordlist."""
    words = [secrets.choice(WORDLIST) for _ in range(num_words)]
    # Add a number and special char for extra entropy
    words.append(str(secrets.randbelow(900) + 100))
    words.append(secrets.choice("!@#$%"))
    random.shuffle(words)
    return separator.join(words)


def generate_memorable(base_word: str = "") -> str:
    """
    Memorable but strong password using a pattern:
    Word + numbers + special + Word (capitalized)
    """
    word1 = secrets.choice(WORDLIST).capitalize()
    word2 = secrets.choice(WORDLIST).capitalize()
    nums  = str(secrets.randbelow(9000) + 1000)
    sym   = secrets.choice("!@#$%^&*")
    return f"{word1}{nums}{sym}{word2}"


def generate_pin(length: int = 6) -> str:
    """Cryptographically secure numeric PIN."""
    return "".join(str(secrets.randbelow(10)) for _ in range(length))


def suggest_alternatives(original: str = "", count: int = 5) -> List[dict]:
    """
    Return a list of suggested passwords with their types and descriptions.
    """
    suggestions = []

    # 1. Strong random passwords (various lengths)
    for length in [16, 20, 24]:
        pwd = generate_strong(length=length)
        suggestions.append({
            "type":        "Strong Random",
            "password":    pwd,
            "length":      len(pwd),
            "description": f"{length}-character random password — maximum security",
        })

    # 2. Passphrases
    for words, sep in [(4, "-"), (5, "_"), (4, ".")]:
        pwd = generate_passphrase(num_words=words, separator=sep)
        suggestions.append({
            "type":        "Passphrase",
            "password":    pwd,
            "length":      len(pwd),
            "description": f"{words}-word passphrase — easy to remember, hard to crack",
        })

    # 3. Memorable passwords
    for _ in range(2):
        pwd = generate_memorable()
        suggestions.append({
            "type":        "Memorable",
            "password":    pwd,
            "length":      len(pwd),
            "description": "Word-based memorable pattern — balanced security & recall",
        })

    # Shuffle and return requested count
    random.shuffle(suggestions)
    return suggestions[:count]


def strengthen_password(password: str) -> str:
    """
    Attempt to strengthen an existing password by applying
    transformations: capitalization, inserting specials, appending digits.
    """
    if not password:
        return generate_strong()

    result = list(password)

    # Capitalize first and a random middle character
    if result:
        result[0] = result[0].upper()
    if len(result) > 4:
        mid = len(result) // 2
        result[mid] = result[mid].upper()

    # Insert a special char at a random position
    pos = secrets.randbelow(len(result) + 1)
    result.insert(pos, secrets.choice(SPECIAL_CHARS))

    # Append 2–4 random digits
    num_digits = secrets.randbelow(3) + 2
    result.extend(str(secrets.randbelow(10)) for _ in range(num_digits))

    return "".join(result)
