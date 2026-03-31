#!/usr/bin/env bash
set -euo pipefail

echo "==> Installing build dependencies..."
pip install -r requirements.txt

echo "==> Building standalone executable..."
pyinstaller --onefile --name shadowcheck --clean shadowcheck.py

echo ""
echo "==> Done! Binary at: dist/shadowcheck"
