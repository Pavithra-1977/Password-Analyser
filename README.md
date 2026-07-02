# 🔐 Password Analyzer Pro

A **professional, full-featured password security tool** built with Python — featuring a web dashboard, CLI interface, entropy analysis, crack time estimation, pattern detection, password generation, and SQLite history tracking.

---

## Features

- **Real-time strength scoring** (0–100) with letter grades (A+ to F)
- **Shannon entropy calculation** in bits
- **Pattern detection**: keyboard walks, sequential chars, repeated chars, date patterns, leet-speak
- **Top common password detection** (300+ dictionary entries)
- **Crack time estimation** across 5 attack scenarios (online, offline, GPU cluster)
- **Password generator**: random, passphrase, and memorable styles
- **Auto-strengthen**: transforms weak passwords into strong ones
- **SQLite history** with SHA-256 hashing — no raw passwords stored
- **Reuse prevention**: blocks re-use of previous passwords per user
- **Web UI**: animated dashboard with dark/light mode, real-time analysis
- **CLI**: colorful terminal interface, batch mode, interactive mode

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Launch Web UI

```bash
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### 3. Use the CLI

```bash
# Interactive mode
python cli.py

# Analyze a password
python cli.py analyze "MyP@ssw0rd" --user alice

# Generate strong passwords
python cli.py generate --count 8

# Analyze a file of passwords (one per line)
python cli.py batch passwords.txt

# View history
python cli.py history alice

# Global statistics
python cli.py stats
```

---

## Project Structure

```
password-analyzer/
├── app.py           — Flask web server + REST API
├── analyzer.py      — Core analysis engine
├── generator.py     — Password generation & suggestions
├── database.py      — SQLite history & reuse prevention
├── cli.py           — CLI interface
├── requirements.txt
├── templates/
│   └── index.html   — Web dashboard (single-file, no build step)
└── password_history.db  (auto-created on first run)
```

---

## REST API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/analyze` | Analyze a password |
| POST | `/api/generate` | Generate suggestions |
| POST | `/api/strengthen` | Auto-strengthen a password |
| GET  | `/api/quick-generate` | One-click strong password |
| POST | `/api/history/save` | Save to user history |
| POST | `/api/history/check` | Check for reuse |
| GET  | `/api/history/<user>` | Get history metadata |
| DELETE | `/api/history/<user>` | Delete user history |
| GET  | `/api/stats` | Global statistics |

---

## Security Notes

- Raw passwords are **never stored** in the database — only SHA-256 hashes for comparison
- The history feature is for **personal/local use** — change `app.secret_key` before deploying
- This tool is for **educational and personal security use**

---

## License

MIT
