"""
Password Analysis Engine
========================
Core module for evaluating password strength with entropy calculation,
pattern detection, crack time estimation, and detailed feedback.
"""

import re
import math
import string
from typing import Dict, List, Tuple, Any


# ─── Top 300 most common passwords ───────────────────────────────────────────
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "1234567",
    "1234567890", "qwerty", "abc123", "111111", "123123", "admin",
    "letmein", "welcome", "monkey", "1234", "sunshine", "princess",
    "password1", "shadow", "superman", "michael", "football", "charlie",
    "master", "dragon", "pass", "baseball", "iloveyou", "trustno1",
    "hello", "ninja", "mustang", "access", "passw0rd", "login",
    "jesus", "batman", "test", "qwerty123", "robert", "thomas",
    "hockey", "ranger", "daniel", "starwars", "klaster", "112233",
    "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcvbn", "555555", "11111111", "31415926", "bitcoin", "maverick",
    "cheese", "ginger", "qwerty1", "tigger", "123qwe", "welcome1",
    "letmein1", "password2", "abc1234", "1q2w3e", "1q2w3e4r",
    "qwertyuiop", "myspace1", "fuckyou", "hunter", "asshole",
    "corvette", "qwert", "samurai", "harley", "silver", "james",
    "david", "jordan", "steve", "andrew", "thomas", "hunter2",
    "donald", "richard", "merlin", "golden", "cookie", "secret",
    "matrix", "winter", "summer", "spring", "autumn", "flower",
    "freedom", "phoenix", "samsung", "andrea", "sophie", "jessica",
    "joshua", "heaven", "ranger1", "dallas", "yankees", "dragon1",
    "apple", "banana", "orange", "purple", "yellow", "coffee",
    "internet", "guitar", "thunder", "oliver", "soccer", "pepper1",
    "monster", "killer", "school", "london", "paris", "berlin",
    "toronto", "sydney", "moscow", "tiger", "eagle", "panther",
    "jaguar", "falcon", "mustang1", "ferrari", "porsche", "lamborghini",
    "midnight", "rainbow", "butterfl", "princess1", "lovely",
    "beautiful", "password!", "p@ssword", "passw0rd1", "P@ssw0rd",
}

# ─── Keyboard adjacency patterns ──────────────────────────────────────────────
KEYBOARD_SEQUENCES = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "qwerty", "asdfgh", "zxcvbn", "qweasd", "qazwsx",
    "1qaz2wsx", "1234qwer",
]

# ─── Character sets ────────────────────────────────────────────────────────────
CHAR_SETS = {
    "lowercase":  (string.ascii_lowercase, 26),
    "uppercase":  (string.ascii_uppercase, 26),
    "digits":     (string.digits, 10),
    "special":    (string.punctuation, 32),
}

# ─── Crack speed assumptions (guesses/second) ─────────────────────────────────
CRACK_SPEEDS = {
    "Online (throttled)":    10,
    "Online (unthrottled)":  1_000,
    "Offline (MD5)":         10_000_000_000,
    "Offline (bcrypt)":      10_000,
    "GPU cluster (SHA-1)":   100_000_000_000,
}


def _pool_size(password: str) -> int:
    """Calculate character pool size for entropy."""
    pool = 0
    for _, (chars, size) in CHAR_SETS.items():
        if any(c in chars for c in password):
            pool += size
    return pool or 1


def calculate_entropy(password: str) -> float:
    """Shannon entropy in bits."""
    pool = _pool_size(password)
    return len(password) * math.log2(pool)


def _detect_sequences(password: str) -> List[str]:
    """Detect sequential patterns (abc, 123, qwerty)."""
    issues = []
    lower = password.lower()

    # Numeric sequences
    for i in range(len(password) - 2):
        chunk = password[i:i+3]
        if chunk.isdigit():
            diffs = [int(chunk[j+1]) - int(chunk[j]) for j in range(len(chunk)-1)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                issues.append(f"Sequential digits '{chunk}'")
                break

    # Alphabetic sequences
    for i in range(len(lower) - 2):
        chunk = lower[i:i+3]
        if chunk.isalpha():
            diffs = [ord(chunk[j+1]) - ord(chunk[j]) for j in range(len(chunk)-1)]
            if all(d == 1 for d in diffs) or all(d == -1 for d in diffs):
                issues.append(f"Sequential letters '{chunk}'")
                break

    # Keyboard walk
    for seq in KEYBOARD_SEQUENCES:
        for length in range(4, len(seq)+1):
            for start in range(len(seq) - length + 1):
                sub = seq[start:start+length]
                if sub in lower:
                    issues.append(f"Keyboard pattern '{sub}'")
                    return issues  # one is enough

    return issues


def _detect_repeats(password: str) -> List[str]:
    """Detect repeated characters."""
    issues = []
    lower = password.lower()

    # Same char repeated 3+ times
    m = re.search(r'(.)\1{2,}', lower)
    if m:
        issues.append(f"Repeated character '{m.group(1)}' × {len(m.group(0))}")

    # All same char
    if len(set(password)) == 1:
        issues.append("Password uses only one unique character")

    return issues


def _detect_leet_speak(password: str) -> bool:
    """Check if password is likely a leet-speak word."""
    leet_map = str.maketrans("@3!|01$5+", "aeiloisst")
    translated = password.lower().translate(leet_map)
    return translated in COMMON_PASSWORDS


def _detect_date_pattern(password: str) -> bool:
    """Check for embedded date patterns."""
    patterns = [
        r'\b(19|20)\d{2}\b',          # year
        r'\b\d{1,2}[/-]\d{1,2}\b',   # mm/dd
        r'\b\d{8}\b',                 # YYYYMMDD
        r'\b\d{6}\b',                 # MMDDYY
    ]
    return any(re.search(p, password) for p in patterns)


def _score_length(length: int) -> Tuple[int, str]:
    if length < 6:
        return 0, "Too short (minimum 12 recommended)"
    elif length < 8:
        return 10, "Very short — aim for 12+ characters"
    elif length < 10:
        return 20, "Short — aim for 12+ characters"
    elif length < 12:
        return 30, "Moderate length — 12+ is better"
    elif length < 16:
        return 40, "Good length"
    elif length < 20:
        return 50, "Great length"
    else:
        return 60, "Excellent length"


def _score_complexity(password: str) -> Tuple[int, List[str]]:
    score = 0
    missing = []
    has = {k: any(c in chars for c in password) for k, (chars, _) in CHAR_SETS.items()}

    if has["lowercase"]:
        score += 10
    else:
        missing.append("lowercase letters")

    if has["uppercase"]:
        score += 10
    else:
        missing.append("uppercase letters")

    if has["digits"]:
        score += 10
    else:
        missing.append("numbers")

    if has["special"]:
        score += 15
    else:
        missing.append("special characters (!@#$...)")

    return score, missing


def _crack_times(entropy: float) -> Dict[str, str]:
    """Estimate crack time for different attack scenarios."""
    guesses = 2 ** entropy
    times = {}
    for scenario, speed in CRACK_SPEEDS.items():
        seconds = guesses / speed
        times[scenario] = _format_time(seconds)
    return times


def _format_time(seconds: float) -> str:
    if seconds < 1:
        return "Instantly"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds/60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    elif seconds < 2592000:
        return f"{seconds/86400:.1f} days"
    elif seconds < 31536000:
        return f"{seconds/2592000:.1f} months"
    elif seconds < 3153600000:
        return f"{seconds/31536000:.1f} years"
    else:
        centuries = seconds / 31536000 / 100
        if centuries > 1_000_000:
            return "Practically forever"
        return f"{centuries:.1f} centuries"


def _grade(score: int) -> Tuple[str, str]:
    if score >= 90:
        return "A+", "Excellent"
    elif score >= 80:
        return "A", "Very Strong"
    elif score >= 70:
        return "B", "Strong"
    elif score >= 60:
        return "C", "Moderate"
    elif score >= 40:
        return "D", "Weak"
    else:
        return "F", "Very Weak"


def analyze(password: str) -> Dict[str, Any]:
    """
    Full password analysis. Returns a structured dict with:
    - score (0–100)
    - grade
    - entropy
    - length
    - checks (per-category results)
    - issues (list of detected problems)
    - suggestions (list of improvement tips)
    - crack_times (per-scenario estimates)
    - char_stats
    """
    if not password:
        return {"error": "Empty password"}

    issues: List[str] = []
    suggestions: List[str] = []

    # ── Length ────────────────────────────────────────────────────────────────
    length = len(password)
    len_score, len_feedback = _score_length(length)
    if len_score < 40:
        suggestions.append(len_feedback)

    # ── Complexity ────────────────────────────────────────────────────────────
    comp_score, missing_types = _score_complexity(password)
    if missing_types:
        suggestions.append(f"Add {', '.join(missing_types)}")

    # ── Unique character ratio ─────────────────────────────────────────────────
    unique_ratio = len(set(password)) / length
    if unique_ratio < 0.5:
        unique_score = 0
        issues.append("Low character diversity")
        suggestions.append("Use more unique characters — avoid repetition")
    elif unique_ratio < 0.75:
        unique_score = 5
    else:
        unique_score = 10

    # ── Common password check ─────────────────────────────────────────────────
    is_common = password.lower() in COMMON_PASSWORDS
    is_leet = _detect_leet_speak(password)
    if is_common:
        issues.append("This is one of the most commonly used passwords")
        suggestions.append("Never use dictionary passwords — they're cracked in seconds")
        common_penalty = -30
    elif is_leet:
        issues.append("Leet-speak substitution of a common word detected")
        suggestions.append("Leet-speak (@ for a, 3 for e) is well-known to attackers")
        common_penalty = -15
    else:
        common_penalty = 0

    # ── Pattern detection ─────────────────────────────────────────────────────
    seq_issues = _detect_sequences(password)
    rep_issues = _detect_repeats(password)
    has_date   = _detect_date_pattern(password)

    issues += seq_issues + rep_issues
    if seq_issues:
        suggestions.append("Avoid sequential patterns (abc, 123, qwerty)")
    if rep_issues:
        suggestions.append("Avoid repeated characters (aaa, 111)")
    if has_date:
        issues.append("Date pattern detected — easy to guess with personal info")
        suggestions.append("Avoid using birth years or dates")

    pattern_penalty = (len(seq_issues) + len(rep_issues)) * 5 + (10 if has_date else 0)

    # ── Entropy ───────────────────────────────────────────────────────────────
    entropy = calculate_entropy(password)
    if entropy < 28:
        entropy_score = 0
        suggestions.append("Extremely low entropy — password is trivially guessable")
    elif entropy < 36:
        entropy_score = 5
    elif entropy < 60:
        entropy_score = 10
    else:
        entropy_score = 20

    # ── Total score ───────────────────────────────────────────────────────────
    raw_score = len_score + comp_score + unique_score + entropy_score
    total = max(0, min(100, raw_score + common_penalty - pattern_penalty))

    grade, label = _grade(total)

    # ── Character stats ───────────────────────────────────────────────────────
    char_stats = {
        "lowercase":  sum(1 for c in password if c in string.ascii_lowercase),
        "uppercase":  sum(1 for c in password if c in string.ascii_uppercase),
        "digits":     sum(1 for c in password if c in string.digits),
        "special":    sum(1 for c in password if c in string.punctuation),
        "total":      length,
        "unique":     len(set(password)),
    }

    # ── Crack times ───────────────────────────────────────────────────────────
    crack_times = _crack_times(entropy)

    return {
        "score":       total,
        "grade":       grade,
        "label":       label,
        "entropy":     round(entropy, 2),
        "length":      length,
        "unique_ratio": round(unique_ratio, 2),
        "is_common":   is_common,
        "is_leet":     is_leet,
        "has_date_pattern": has_date,
        "issues":      issues,
        "suggestions": suggestions,
        "crack_times": crack_times,
        "char_stats":  char_stats,
        "checks": {
            "length":      {"score": len_score,   "max": 60,  "label": len_feedback},
            "complexity":  {"score": comp_score,  "max": 45,  "missing": missing_types},
            "uniqueness":  {"score": unique_score,"max": 10,  "ratio": unique_ratio},
            "entropy":     {"score": entropy_score,"max": 20, "bits": round(entropy, 2)},
        },
    }
