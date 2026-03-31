#!/usr/bin/env python3
"""shadowcheck — Local AI Footprint Scanner

Scans your machine for signs of AI tool usage. All analysis is local only.
No data is transmitted anywhere.
"""

import argparse
import json
import os
import platform
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from dataclasses import dataclass, field
from glob import glob
from pathlib import Path

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Detection Data
# ---------------------------------------------------------------------------

AI_DOMAINS: dict[str, str] = {
    "openai.com": "OpenAI",
    "chat.openai.com": "ChatGPT",
    "api.openai.com": "OpenAI API",
    "claude.ai": "Claude",
    "anthropic.com": "Anthropic",
    "api.anthropic.com": "Anthropic API",
    "perplexity.ai": "Perplexity",
    "gemini.google.com": "Gemini",
    "openrouter.ai": "OpenRouter",
    "poe.com": "Poe",
    "cursor.com": "Cursor",
    "cursor.sh": "Cursor",
    "ollama.com": "Ollama",
    "huggingface.co": "Hugging Face",
    "groq.com": "Groq",
    "together.ai": "Together AI",
    "mistral.ai": "Mistral",
    "replicate.com": "Replicate",
    "copilot.github.com": "GitHub Copilot",
    "v0.dev": "v0",
    "bolt.new": "Bolt",
    "phind.com": "Phind",
    "codeium.com": "Codeium",
    "tabnine.com": "Tabnine",
    "sourcegraph.com/cody": "Sourcegraph Cody",
}

SHELL_KEYWORDS: dict[str, str] = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "claude": "Claude",
    "gemini": "Gemini",
    "ollama": "Ollama",
    "aider": "Aider",
    "cursor": "Cursor",
    "openrouter": "OpenRouter",
    "langchain": "LangChain",
    "llamaindex": "LlamaIndex",
    "autogen": "AutoGen",
    "crewai": "CrewAI",
    "mistral": "Mistral",
    "perplexity": "Perplexity",
    "copilot": "GitHub Copilot",
    "sgpt": "ShellGPT",
    "chatgpt": "ChatGPT",
}

AI_ENV_PATTERNS: list[str] = [
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "HF_TOKEN",
    "HUGGINGFACE",
    "CLAUDE_",
    "GOOGLE_AI_",
    "CODEIUM_",
    "TABNINE_",
    "COPILOT_",
    "CURSOR_",
    "OLLAMA_",
]

AI_PACKAGES: dict[str, str] = {
    # Python
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "langchain": "LangChain",
    "llama-index": "LlamaIndex",
    "llamaindex": "LlamaIndex",
    "transformers": "Hugging Face Transformers",
    "huggingface-hub": "Hugging Face Hub",
    "cohere": "Cohere",
    "replicate": "Replicate",
    "together": "Together AI",
    "groq": "Groq",
    "mistralai": "Mistral",
    "ollama": "Ollama",
    "autogen": "AutoGen",
    "crewai": "CrewAI",
    "claude-code": "Claude Code",
    "codex": "OpenAI Codex",
    # JavaScript / npm
    "@anthropic-ai/sdk": "Anthropic SDK",
    "@ai-sdk/": "Vercel AI SDK",
    "@openai/": "OpenAI SDK",
    "@huggingface/inference": "Hugging Face",
    "cohere-ai": "Cohere",
    "@modelcontextprotocol/sdk": "Model Context Protocol",
    "@aws-sdk/client-bedrock": "AWS Bedrock",
    "openai-whisper": "OpenAI Whisper",
}

AI_CONFIG_FILES: set[str] = {
    ".cursorrules",
    ".cursorignore",
    ".github/copilot-instructions.md",
    "copilot-instructions.md",
    ".copilotignore",
    "AGENTS.md",
    "CLAUDE.md",
    ".aider.conf.yml",
    ".aider.input.history",
    ".aider.chat.history.md",
    ".mcp.json",
    "mcp.json",
    ".codex",
}

# Directories whose mere presence is an AI indicator
AI_INDICATOR_DIRS: set[str] = {
    ".claude",
    ".cursor",
    ".codex",
    ".aider",
    ".continue",
    ".copilot",
}

SOURCE_AI_PATTERNS: list[tuple[str, str]] = [
    (r"\bfrom\s+openai\s+import\b", "OpenAI import"),
    (r"\bimport\s+openai\b", "OpenAI import"),
    (r"\bfrom\s+anthropic\s+import\b", "Anthropic import"),
    (r"\bimport\s+anthropic\b", "Anthropic import"),
    (r"\bfrom\s+langchain", "LangChain import"),
    (r"\bfrom\s+llama_index", "LlamaIndex import"),
    (r"@anthropic-ai/sdk", "Anthropic SDK"),
    (r"client\.chat\.completions\.create", "OpenAI API call"),
    (r"anthropic\.Anthropic\(", "Anthropic API call"),
    (r"\bChatOpenAI\b", "LangChain ChatOpenAI"),
    (r"\bChatAnthropic\b", "LangChain ChatAnthropic"),
    (r"api\.openai\.com", "OpenAI API endpoint"),
    (r"api\.anthropic\.com", "Anthropic API endpoint"),
    (r"@modelcontextprotocol/", "Model Context Protocol"),
    (r"bedrock-runtime", "AWS Bedrock"),
    (r"\bcodex\b", "OpenAI Codex"),
]

COMPILED_SOURCE_PATTERNS = [(re.compile(p), label) for p, label in SOURCE_AI_PATTERNS]

SKIP_DIRS: set[str] = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".next", ".nuxt", "target",
}

SCAN_EXTENSIONS: set[str] = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".ipynb", ".ps1", ".sh", ".rb", ".go", ".rs", ".java",
}

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    category: str
    indicator: str
    detail: str
    source: str


@dataclass
class CategoryResult:
    name: str
    icon: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def has_hits(self) -> bool:
        return len(self.findings) > 0


@dataclass
class ScanReport:
    browser: CategoryResult
    shell: CategoryResult
    project: CategoryResult
    env: CategoryResult
    scan_path: str
    timestamp: str

    @property
    def categories(self) -> list[CategoryResult]:
        return [self.browser, self.shell, self.project, self.env]

    @property
    def categories_with_hits(self) -> int:
        return sum(1 for c in self.categories if c.has_hits)

    @property
    def level(self) -> str:
        n = self.categories_with_hits
        if n == 0:
            return "NONE"
        elif n == 1:
            return "LOW"
        elif n == 2:
            return "MODERATE"
        else:
            return "HIGH"


# ---------------------------------------------------------------------------
# Terminal Colors
# ---------------------------------------------------------------------------

class Term:
    def __init__(self, force_off: bool = False):
        self.enabled = not force_off and self._detect()

    def _detect(self) -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
            return False
        if platform.system() == "Windows":
            try:
                import ctypes
                kernel32 = ctypes.windll.kernel32
                handle = kernel32.GetStdHandle(-11)
                mode = ctypes.c_ulong()
                kernel32.GetConsoleMode(handle, ctypes.byref(mode))
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
                return True
            except Exception:
                return False
        return True

    def _wrap(self, code: int, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, t: str) -> str:
        return self._wrap(1, t)

    def dim(self, t: str) -> str:
        return self._wrap(2, t)

    def red(self, t: str) -> str:
        return self._wrap(91, t)

    def green(self, t: str) -> str:
        return self._wrap(92, t)

    def yellow(self, t: str) -> str:
        return self._wrap(93, t)

    def cyan(self, t: str) -> str:
        return self._wrap(96, t)

    def magenta(self, t: str) -> str:
        return self._wrap(95, t)

    def white(self, t: str) -> str:
        return self._wrap(97, t)


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------

def _chrome_time_threshold(days_ago: int = 90) -> int:
    """Chrome stores timestamps as microseconds since 1601-01-01."""
    return int((time.time() + 11644473600 - days_ago * 86400) * 1_000_000)


def _get_browser_dirs() -> list[tuple[str, Path]]:
    """Return list of (browser_name, profile_base_dir) for Chromium browsers."""
    home = Path.home()
    system = platform.system()
    dirs: list[tuple[str, Path]] = []

    if system == "Darwin":
        dirs.append(("Chrome", home / "Library/Application Support/Google/Chrome"))
        dirs.append(("Edge", home / "Library/Application Support/Microsoft Edge"))
    elif system == "Windows":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            dirs.append(("Chrome", Path(local) / "Google/Chrome/User Data"))
            dirs.append(("Edge", Path(local) / "Microsoft/Edge/User Data"))
    else:
        # Linux
        dirs.append(("Chrome", home / ".config/google-chrome"))
        dirs.append(("Edge", home / ".config/microsoft-edge"))

    return dirs


def scan_browser_history() -> CategoryResult:
    result = CategoryResult(name="Browser Activity", icon="\U0001f310")
    threshold = _chrome_time_threshold(90)
    aggregated: dict[str, dict[str, int]] = {}  # tool_name -> {browser: count}

    for browser_name, base_dir in _get_browser_dirs():
        if not base_dir.is_dir():
            continue
        history_files = glob(str(base_dir / "*/History"))
        for hist_path in history_files:
            tmp_path = None
            try:
                tmp_fd, tmp_path = tempfile.mkstemp(suffix=".db")
                os.close(tmp_fd)
                shutil.copy2(hist_path, tmp_path)
                conn = sqlite3.connect(tmp_path)
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    "SELECT url, visit_count FROM urls WHERE last_visit_time > ?",
                    (threshold,),
                )
                for row in cursor:
                    url = row["url"].lower()
                    # Use longest matching domain to avoid double-counting
                    best_domain = ""
                    best_tool = ""
                    for domain, tool_name in AI_DOMAINS.items():
                        if domain in url and len(domain) > len(best_domain):
                            best_domain = domain
                            best_tool = tool_name
                    if best_tool:
                        if best_tool not in aggregated:
                            aggregated[best_tool] = {}
                        aggregated[best_tool][browser_name] = (
                            aggregated[best_tool].get(browser_name, 0)
                            + row["visit_count"]
                        )
                conn.close()
            except Exception:
                pass
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    for tool_name, browsers in sorted(aggregated.items()):
        parts = []
        for browser, count in sorted(browsers.items()):
            parts.append(f"{count} visits via {browser}")
        result.findings.append(
            Finding(
                category="browser",
                indicator=tool_name,
                detail=", ".join(parts),
                source="Browser History",
            )
        )

    return result


def _get_shell_history_files() -> list[Path]:
    """Return list of shell history file paths for the current platform."""
    home = Path.home()
    candidates = [
        home / ".zsh_history",
        home / ".bash_history",
    ]
    system = platform.system()
    if system == "Windows":
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            candidates.append(
                Path(appdata)
                / "Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
            )
    elif system == "Darwin" or system == "Linux":
        candidates.append(home / ".local/share/fish/fish_history")

    return [f for f in candidates if f.is_file()]


def _parse_history_line(line: str) -> str:
    """Extract command from a history line, handling zsh extended format."""
    stripped = line.strip()
    if stripped.startswith(": ") and ";" in stripped:
        # zsh extended format:  : 1719926475:0;actual command
        return stripped.split(";", 1)[1]
    return stripped


def scan_shell_history() -> CategoryResult:
    result = CategoryResult(name="Shell / Command History", icon="\U0001f4bb")
    keyword_counts: dict[str, int] = {}
    keyword_sources: dict[str, set[str]] = {}

    for hist_file in _get_shell_history_files():
        try:
            data = hist_file.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue

        filename = hist_file.name
        for line in data.splitlines():
            cmd = _parse_history_line(line).lower()
            if not cmd:
                continue
            for keyword, tool_name in SHELL_KEYWORDS.items():
                if keyword in cmd:
                    keyword_counts[tool_name] = keyword_counts.get(tool_name, 0) + 1
                    if tool_name not in keyword_sources:
                        keyword_sources[tool_name] = set()
                    keyword_sources[tool_name].add(filename)

    for tool_name in sorted(keyword_counts):
        count = keyword_counts[tool_name]
        sources = ", ".join(sorted(keyword_sources[tool_name]))
        word = "occurrence" if count == 1 else "occurrences"
        result.findings.append(
            Finding(
                category="shell",
                indicator=tool_name,
                detail=f"{count} {word}",
                source=sources,
            )
        )

    return result


def scan_project(scan_path: Path) -> CategoryResult:
    result = CategoryResult(name="Project Findings", icon="\U0001f4c2")
    scan_root = scan_path.resolve()
    max_depth = 6
    max_files = 5000
    file_count = 0

    for dirpath, dirnames, filenames in os.walk(scan_root, followlinks=False):
        # Detect AI indicator directories, then prune their contents
        kept = []
        for d in dirnames:
            if d in AI_INDICATOR_DIRS:
                rel_dir = Path(dirpath, d).relative_to(scan_root)
                result.findings.append(
                    Finding(
                        category="project",
                        indicator="AI tool directory",
                        detail=f"{d}/ present",
                        source=f"./{rel_dir}",
                    )
                )
                # Don't recurse into it — presence is enough
            elif d in SKIP_DIRS:
                pass  # skip entirely
            else:
                kept.append(d)
        dirnames[:] = kept

        # Enforce depth limit
        rel = Path(dirpath).relative_to(scan_root)
        depth = len(rel.parts)
        if depth > max_depth:
            dirnames.clear()
            continue

        for filename in filenames:
            if file_count >= max_files:
                break
            file_count += 1

            filepath = Path(dirpath) / filename
            rel_path = filepath.relative_to(scan_root)
            rel_str = str(rel_path)

            # Config file detection
            if filename in AI_CONFIG_FILES or rel_str.replace("\\", "/") in AI_CONFIG_FILES:
                result.findings.append(
                    Finding(
                        category="project",
                        indicator="AI config file",
                        detail=f"{filename} present",
                        source=f"./{rel_str}",
                    )
                )
                continue

            # Dependency file scanning
            if filename in ("requirements.txt", "Pipfile", "pyproject.toml", "package.json"):
                try:
                    content = filepath.read_text(encoding="utf-8", errors="replace")
                    lines = content[:50000]  # cap reading
                    for pkg, tool_name in AI_PACKAGES.items():
                        if pkg in lines:
                            result.findings.append(
                                Finding(
                                    category="project",
                                    indicator=tool_name,
                                    detail=f"dependency: {pkg}",
                                    source=f"./{rel_str}",
                                )
                            )
                except OSError:
                    pass
                continue

            # Env file scanning
            if filename.startswith(".env"):
                try:
                    content = filepath.read_text(encoding="utf-8", errors="replace")
                    for line in content.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        var_name = line.split("=", 1)[0].strip()
                        for pattern in AI_ENV_PATTERNS:
                            if var_name == pattern or var_name.startswith(pattern):
                                result.findings.append(
                                    Finding(
                                        category="project",
                                        indicator="API key variable",
                                        detail=f"{var_name} defined",
                                        source=f"./{rel_str}",
                                    )
                                )
                                break
                except OSError:
                    pass
                continue

            # Source file scanning (skip ourselves)
            if filename == "shadowcheck.py" and filepath.resolve() == Path(__file__).resolve():
                continue
            suffix = filepath.suffix.lower()
            if suffix in SCAN_EXTENSIONS:
                try:
                    lines = filepath.read_text(encoding="utf-8", errors="replace").splitlines()[:200]
                    content = "\n".join(lines)
                    for pattern, label in COMPILED_SOURCE_PATTERNS:
                        if pattern.search(content):
                            result.findings.append(
                                Finding(
                                    category="project",
                                    indicator=label,
                                    detail=f"found in source",
                                    source=f"./{rel_str}",
                                )
                            )
                            break  # one match per file is enough
                except (OSError, UnicodeDecodeError):
                    pass

        if file_count >= max_files:
            break

    return result


def scan_env_vars() -> CategoryResult:
    result = CategoryResult(name="Environment Variables", icon="\U0001f511")

    for var_name in sorted(os.environ.keys()):
        for pattern in AI_ENV_PATTERNS:
            if var_name == pattern or var_name.startswith(pattern):
                result.findings.append(
                    Finding(
                        category="env",
                        indicator=var_name,
                        detail="is set",
                        source="environment",
                    )
                )
                break

    return result


# ---------------------------------------------------------------------------
# Report Formatters
# ---------------------------------------------------------------------------

def format_terminal_report(report: ScanReport, term: Term) -> str:
    lines: list[str] = []
    w = 60  # report width
    rule = "\u2500" * w

    # Title block — big and bold
    title = "\u2588\u2588\u2588 ShadowCheck"
    subtitle = "Local AI Footprint Scanner"
    lines.append("")
    lines.append(f"  {term.cyan('\u256d' + rule + '\u256e')}")
    lines.append(f"  {term.cyan('\u2502')}  {term.bold(term.cyan(title))}{' ' * (w - len(title) - 2)}{term.cyan('\u2502')}")
    lines.append(f"  {term.cyan('\u2502')}  {term.dim(subtitle)}{' ' * (w - len(subtitle) - 2)}{term.cyan('\u2502')}")
    lines.append(f"  {term.cyan('\u2570' + rule + '\u256f')}")
    lines.append(term.dim(f"  {report.timestamp}"))
    lines.append("")

    # Category sections
    for cat in report.categories:
        hit_count = len(cat.findings)
        if hit_count > 0:
            badge = term.bold(term.red(f" [{hit_count}]"))
        else:
            badge = term.dim(" [0]")

        header = f"  {cat.icon}  {term.bold(term.white(cat.name))}{badge}"
        lines.append(header)
        lines.append(term.dim(f"  {rule}"))

        if cat.has_hits:
            for f in cat.findings:
                if cat.name == "Environment Variables":
                    indicator = term.bold(term.red(f.indicator))
                elif cat.name == "Browser Activity":
                    indicator = term.bold(term.cyan(f.indicator))
                elif cat.name == "Shell / Command History":
                    indicator = term.bold(term.magenta(f.indicator))
                else:
                    indicator = term.bold(term.yellow(f.indicator))
                detail = term.dim(f.detail)
                source = term.dim(f"({f.source})") if f.source != "environment" else ""
                if source:
                    lines.append(f"    \u25b8 {indicator}  {detail}  {source}")
                else:
                    lines.append(f"    \u25b8 {indicator}  {detail}")
        else:
            lines.append(term.green(f"    \u2713 No indicators found"))

        lines.append("")

    # Assessment block
    level = report.level
    total_findings = sum(len(c.findings) for c in report.categories)

    if level in ("NONE", "LOW"):
        level_colored = term.bold(term.green(f" {level} "))
        bar_color = term.green
    elif level == "MODERATE":
        level_colored = term.bold(term.yellow(f" {level} "))
        bar_color = term.yellow
    else:
        level_colored = term.bold(term.red(f" {level} "))
        bar_color = term.red

    lines.append(bar_color(f"  {'=' * w}"))
    lines.append(f"  {term.bold('Assessment:')} {level_colored} likelihood of AI tool usage")
    lines.append(
        f"  {term.dim(f'{report.categories_with_hits} of 4 categories matched')}  "
        f"{term.dim(f'\u2022 {total_findings} total signals')}"
    )
    lines.append(bar_color(f"  {'=' * w}"))
    lines.append("")

    # Privacy footer
    lines.append(f"  {term.dim('\U0001f512 All scans ran locally. No data was transmitted.')}")
    lines.append("")

    return "\n".join(lines)


def format_json_report(report: ScanReport) -> str:
    data = {
        "version": "1.0",
        "timestamp": report.timestamp,
        "scan_path": report.scan_path,
        "assessment": report.level,
        "categories_matched": report.categories_with_hits,
        "categories": {},
    }
    for cat in report.categories:
        key = cat.name.lower().replace(" / ", "_").replace(" ", "_")
        data["categories"][key] = {
            "findings": [
                {
                    "indicator": f.indicator,
                    "detail": f.detail,
                    "source": f.source,
                }
                for f in cat.findings
            ]
        }
    return json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="shadowcheck",
        description="Scan your machine for signs of AI tool usage. All analysis is local only.",
    )
    parser.add_argument("--json", action="store_true", help="output results as JSON")
    parser.add_argument("--path", type=str, default=".", help="directory to scan for project indicators")
    parser.add_argument("--quiet", action="store_true", help="print assessment level only")
    parser.add_argument("--version", action="version", version=f"shadowcheck {__version__}")
    args = parser.parse_args()

    scan_path = Path(args.path).resolve()
    if not scan_path.is_dir():
        print(f"Error: {args.path} is not a directory", file=sys.stderr)
        sys.exit(1)

    term = Term(force_off=args.json or args.quiet)

    # Run scans
    browser = scan_browser_history()
    shell = scan_shell_history()
    project = scan_project(scan_path)
    env = scan_env_vars()

    from datetime import datetime, timezone

    report = ScanReport(
        browser=browser,
        shell=shell,
        project=project,
        env=env,
        scan_path=str(scan_path),
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    )

    # Output
    if args.quiet:
        print(report.level)
    elif args.json:
        print(format_json_report(report))
    else:
        print(format_terminal_report(report, term))

    # Exit code maps to level
    exit_codes = {"NONE": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3}
    sys.exit(exit_codes.get(report.level, 0))


if __name__ == "__main__":
    main()
