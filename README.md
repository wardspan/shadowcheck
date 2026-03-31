# ShadowCheck

A local-only CLI tool that scans your machine for signs of AI tool usage. Built as a fast, demo-friendly utility for conferences and talks.

## Privacy

- **All analysis is 100% local** — nothing leaves your machine
- No data is transmitted anywhere, ever
- API keys and secrets are never printed — only their presence is reported

## Supported Platforms

- macOS
- Windows

## Quick Start

### Run from source

```bash
python3 shadowcheck.py
```

No dependencies required — uses Python standard library only (Python 3.11+).

### Run standalone binary

Download from [Releases](../../releases), then:

```bash
# macOS
chmod +x shadowcheck
./shadowcheck

# Windows
shadowcheck.exe
```

## Usage

```
shadowcheck [options]

Options:
  --json      Output results as JSON
  --path DIR  Directory to scan for project indicators (default: current dir)
  --quiet     Print assessment level only (NONE, LOW, MODERATE, HIGH)
  --version   Show version
```

## What It Scans

| Category | What it checks |
|----------|---------------|
| **Browser Activity** | Chrome and Edge history for visits to AI-related domains (last 90 days) |
| **Shell / Command History** | zsh, bash, fish, and PowerShell history for AI tool keywords |
| **Project Findings** | Current directory for AI SDKs, API keys, config files, and tool references |
| **Environment Variables** | System environment for AI-related API key variable names |

## Exit Codes

| Code | Level |
|------|-------|
| 0 | NONE |
| 1 | LOW |
| 2 | MODERATE |
| 3 | HIGH |

## Build Standalone Executable

### macOS / Linux

```bash
./build.sh
# Output: dist/shadowcheck
```

### Windows

```cmd
build.bat
REM Output: dist\shadowcheck.exe
```

## Sample Output

```
  ███ ShadowCheck
  Local AI Footprint Scanner
  2025-03-15 14:30:00 UTC
  ──────────────────────────────────────────────────────────

  🌐  Browser Activity
  ──────────────────────────────────────────────────────────
    ▸ ChatGPT  142 visits via Chrome
    ▸ Claude  89 visits via Chrome
    ▸ GitHub Copilot  12 visits via Edge

  💻  Shell / Command History
  ──────────────────────────────────────────────────────────
    ▸ Aider  23 occurrences
    ▸ OpenAI  5 occurrences

  📂  Project Findings
  ──────────────────────────────────────────────────────────
    ▸ OpenAI  dependency: openai  (./requirements.txt)
    ▸ API key variable  OPENAI_API_KEY defined  (./.env)

  🔑  Environment Variables
  ──────────────────────────────────────────────────────────
    ▸ ANTHROPIC_API_KEY  is set

  ──────────────────────────────────────────────────────────
  Assessment: HIGH likelihood of AI tool usage
  4 of 4 categories matched  • 7 total signals

  🔒 All scans ran locally. No data was transmitted.
```

## Limitations

- Detects local signals only — not enterprise-wide detection
- Browser checks support Chrome and Edge (not Safari or Firefox)
- Some checks depend on platform-specific file locations and available history files
- Shell history parsing handles zsh extended format, plain bash, and PowerShell PSReadLine
- Project scan is depth-limited (6 levels) and file-count-limited (5000 files)

## License

MIT
