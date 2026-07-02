#!/usr/bin/env python3
"""
Password Analyzer — CLI Interface
===================================
Feature-rich terminal tool with colored output and interactive mode.

Usage:
  python cli.py                        # interactive mode
  python cli.py analyze "mypassword"   # analyze one password
  python cli.py generate               # generate strong passwords
  python cli.py batch passwords.txt    # analyze a file of passwords
  python cli.py history <username>     # show saved history
"""

import sys
import os
import argparse
import getpass

# ── Try rich; fall back to plain text ────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, BarColumn, TextColumn
    from rich import print as rprint
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None

from analyzer  import analyze
from generator import suggest_alternatives, generate_strong, generate_passphrase
from database  import save_password, get_history, get_stats


# ─── Color helpers ────────────────────────────────────────────────────────────
ANSI = {
    "reset":  "\033[0m",
    "bold":   "\033[1m",
    "red":    "\033[91m",
    "yellow": "\033[93m",
    "green":  "\033[92m",
    "cyan":   "\033[96m",
    "purple": "\033[95m",
    "white":  "\033[97m",
    "gray":   "\033[90m",
}

def _c(text: str, *colors: str) -> str:
    if not sys.stdout.isatty():
        return text
    code = "".join(ANSI.get(c, "") for c in colors)
    return f"{code}{text}{ANSI['reset']}"


def score_color(score: int) -> str:
    if score >= 80: return "green"
    if score >= 60: return "cyan"
    if score >= 40: return "yellow"
    return "red"


def _bar(score: int, width: int = 30) -> str:
    filled = int(score / 100 * width)
    bar = "█" * filled + "░" * (width - filled)
    color = score_color(score)
    return _c(f"[{bar}]", color)


# ─── Display functions ─────────────────────────────────────────────────────────

def print_header():
    print()
    print(_c("╔══════════════════════════════════════════════════╗", "purple", "bold"))
    print(_c("║        🔐  PASSWORD ANALYZER PRO  v1.0           ║", "purple", "bold"))
    print(_c("╚══════════════════════════════════════════════════╝", "purple", "bold"))
    print()


def print_analysis(result: dict, show_password: bool = False):
    score  = result["score"]
    grade  = result["grade"]
    label  = result["label"]
    color  = score_color(score)

    print()
    print(_c(f"  Score: {score}/100  Grade: {grade}  — {label}", color, "bold"))
    print(f"  {_bar(score)}")
    print()

    # Entropy & length
    print(_c("  ── Details ──────────────────────────────────────", "gray"))
    print(f"  Entropy   : {_c(str(result['entropy']) + ' bits', 'cyan')}")
    print(f"  Length    : {_c(str(result['length']) + ' chars', 'cyan')}")
    print(f"  Unique    : {_c(str(result['char_stats']['unique']), 'cyan')} / {result['length']} characters")
    cs = result["char_stats"]
    print(f"  Breakdown : {cs['lowercase']} lower  {cs['uppercase']} upper  {cs['digits']} digits  {cs['special']} special")

    # Flags
    flags = []
    if result["is_common"]:       flags.append(_c("COMMON PASSWORD", "red", "bold"))
    if result["is_leet"]:         flags.append(_c("LEET-SPEAK DETECTED", "yellow", "bold"))
    if result["has_date_pattern"]:flags.append(_c("DATE PATTERN", "yellow"))
    if flags:
        print(f"  Flags     : {', '.join(flags)}")

    # Sub-scores
    print()
    print(_c("  ── Score Breakdown ──────────────────────────────", "gray"))
    for name, ck in result["checks"].items():
        pct = int(ck["score"] / ck["max"] * 100)
        mini_bar = "▓" * (pct // 10) + "░" * (10 - pct // 10)
        print(f"  {name.capitalize():<14} [{mini_bar}]  {ck['score']}/{ck['max']}")

    # Issues
    if result["issues"]:
        print()
        print(_c("  ── Issues ───────────────────────────────────────", "red"))
        for i in result["issues"]:
            print(f"  {_c('✗', 'red')} {i}")

    # Suggestions
    if result["suggestions"]:
        print()
        print(_c("  ── Suggestions ──────────────────────────────────", "cyan"))
        for s in result["suggestions"]:
            print(f"  {_c('→', 'cyan')} {s}")

    # Crack times
    print()
    print(_c("  ── Estimated Crack Times ────────────────────────", "gray"))
    for scenario, t in result["crack_times"].items():
        danger = "red" if ("Instant" in t or "second" in t or "minute" in t) else \
                 "yellow" if ("hour" in t or "day" in t) else "green"
        print(f"  {scenario:<30} {_c(t, danger)}")

    print()


def print_suggestions(suggestions: list):
    print()
    print(_c("  ── Generated Password Suggestions ───────────────", "purple", "bold"))
    print()
    for i, s in enumerate(suggestions, 1):
        color = score_color(s.get("score", 0))
        print(f"  {_c(str(i) + '.', 'gray')} [{_c(s['grade'], color)}] {_c(s['password'], 'white', 'bold')}")
        print(f"     {_c(s['type'] + ' · ' + str(s['length']) + ' chars · ' + str(s.get('entropy','?')) + ' bits', 'gray')}")
    print()


# ─── Commands ─────────────────────────────────────────────────────────────────

def cmd_analyze(password: str, username: str = ""):
    result = analyze(password)
    print_analysis(result)

    if username:
        res = save_password(username, password, result["score"], result["grade"])
        print(_c("  " + res["message"], "green" if res["saved"] else "yellow"))
        print()
    return result


def cmd_generate(count: int = 6):
    suggestions = suggest_alternatives(count=count)

    # Enrich with analysis
    for s in suggestions:
        a = analyze(s["password"])
        s["score"]   = a["score"]
        s["grade"]   = a["grade"]
        s["entropy"] = a["entropy"]

    print_suggestions(suggestions)
    return suggestions


def cmd_batch(filepath: str):
    if not os.path.exists(filepath):
        print(_c(f"  File not found: {filepath}", "red"))
        return

    with open(filepath, "r") as f:
        passwords = [line.strip() for line in f if line.strip()]

    print(f"\n  Analyzing {len(passwords)} passwords…\n")
    print(f"  {'#':<4} {'Score':<7} {'Grade':<7} {'Length':<8} {'Entropy':<12} Password")
    print(f"  {'─'*70}")

    for i, pwd in enumerate(passwords, 1):
        r = analyze(pwd)
        color = score_color(r["score"])
        masked = pwd[:4] + "*" * max(0, len(pwd) - 4)
        print(f"  {i:<4} {_c(str(r['score']), color):<14} {_c(r['grade'], color):<14} "
              f"{r['length']:<8} {r['entropy']:<12} {masked}")

    print()


def cmd_history(username: str):
    history = get_history(username)
    if not history:
        print(_c(f"\n  No history found for '{username}'.\n", "yellow"))
        return

    print(f"\n  History for {_c(username, 'cyan')} ({len(history)} entries)\n")
    print(f"  {'#':<4} {'Grade':<7} {'Score':<7} {'Length':<8} {'Date'}")
    print(f"  {'─'*50}")
    for i, h in enumerate(history, 1):
        color = score_color(h.get("score") or 0)
        print(f"  {i:<4} {_c(h['grade'], color):<14} {h['score']:<7} {h['length']:<8} {h['created_at'][:10]}")
    print()


def cmd_stats():
    s = get_stats()
    if not s.get("total_analyses"):
        print(_c("\n  No statistics yet.\n", "yellow"))
        return

    print()
    print(_c("  ── Global Statistics ────────────────────────────", "purple", "bold"))
    print(f"  Total analyses     : {_c(str(s['total_analyses']), 'cyan')}")
    print(f"  Average score      : {_c(str(s['avg_score']), 'cyan')}")
    print(f"  Average entropy    : {_c(str(s['avg_entropy']) + ' bits', 'cyan')}")
    print(f"  Users tracked      : {_c(str(s['total_users']), 'cyan')}")
    print(f"  Common pwd attempts: {_c(str(s['common_password_attempts']), 'red')}")

    if s.get("grade_distribution"):
        print()
        print("  Grade distribution:")
        for grade, count in sorted(s["grade_distribution"].items()):
            bar = "█" * count
            print(f"    {grade:<4} {bar} ({count})")
    print()


def interactive_mode():
    print_header()
    print("  Commands: analyze · generate · batch · history · stats · quit\n")

    while True:
        try:
            cmd = input(_c("  > ", "purple", "bold")).strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\n  Goodbye!")
            break

        if not cmd:
            continue
        elif cmd in ("q", "quit", "exit"):
            print("\n  Goodbye!")
            break
        elif cmd == "analyze":
            pwd = getpass.getpass(_c("  Password (hidden): ", "gray"))
            user = input(_c("  Username (optional): ", "gray")).strip()
            cmd_analyze(pwd, username=user)
        elif cmd == "generate":
            count = input(_c("  How many? [6]: ", "gray")).strip()
            cmd_generate(int(count) if count.isdigit() else 6)
        elif cmd == "batch":
            path = input(_c("  File path: ", "gray")).strip()
            cmd_batch(path)
        elif cmd == "history":
            user = input(_c("  Username: ", "gray")).strip()
            cmd_history(user)
        elif cmd == "stats":
            cmd_stats()
        elif cmd == "help":
            print("""
  analyze  — Analyze a password
  generate — Generate strong password suggestions
  batch    — Analyze a file of passwords
  history  — View saved password history for a user
  stats    — Show global statistics
  quit     — Exit
""")
        else:
            print(_c(f"  Unknown command: '{cmd}'. Type 'help' for options.\n", "yellow"))


# ─── CLI argument parser ──────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="password-analyzer",
        description="🔐 Professional Password Strength Analyzer",
    )
    sub = parser.add_subparsers(dest="command")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Analyze a password")
    p_analyze.add_argument("password", nargs="?", help="Password string (omit to be prompted securely)")
    p_analyze.add_argument("--user", "-u", default="", help="Save to history for this user")

    # generate
    p_gen = sub.add_parser("generate", help="Generate strong passwords")
    p_gen.add_argument("--count", "-n", type=int, default=6)

    # batch
    p_batch = sub.add_parser("batch", help="Analyze passwords from a file")
    p_batch.add_argument("file", help="Path to file with one password per line")

    # history
    p_hist = sub.add_parser("history", help="View password history for a user")
    p_hist.add_argument("username")

    # stats
    sub.add_parser("stats", help="Show global statistics")

    args = parser.parse_args()

    if args.command == "analyze":
        pwd = args.password or getpass.getpass("Password (hidden): ")
        cmd_analyze(pwd, username=args.user)
    elif args.command == "generate":
        cmd_generate(count=args.count)
    elif args.command == "batch":
        cmd_batch(args.file)
    elif args.command == "history":
        cmd_history(args.username)
    elif args.command == "stats":
        cmd_stats()
    else:
        interactive_mode()


if __name__ == "__main__":
    main()
