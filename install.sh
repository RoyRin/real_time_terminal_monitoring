#!/usr/bin/env bash
# RTT Install Script
# Sets up the directory structure, copies default rules, and hooks into .bashrc

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RTT_DIR="${HOME}/.rtt"

echo "=== RTT Installer ==="
echo ""

# 1. Create directory structure
echo "[1/4] Creating directory structure at ${RTT_DIR}..."
mkdir -p "${RTT_DIR}/logs"
mkdir -p "${RTT_DIR}/rules/llm_generated"
mkdir -p "${RTT_DIR}/reports"

# 2. Copy default rules
echo "[2/4] Installing default detection rules..."
cp "${SCRIPT_DIR}/rules/default_rules.yaml" "${RTT_DIR}/rules/default_rules.yaml"
echo "  Installed $(grep -c '^- id:' "${RTT_DIR}/rules/default_rules.yaml") rules"

# 3. Make scripts executable
echo "[3/4] Setting permissions..."
chmod +x "${SCRIPT_DIR}/bin/rtt_evaluate.py"
chmod +x "${SCRIPT_DIR}/bin/rtt_analyze.py"
chmod +x "${SCRIPT_DIR}/bin/rtt_search.py"
if [[ -f "${SCRIPT_DIR}/bin/rtt_benchmark.py" ]]; then
    chmod +x "${SCRIPT_DIR}/bin/rtt_benchmark.py"
fi

# 4. Check Python dependencies
echo "[4/4] Checking dependencies..."
MISSING=""
python3 -c "import yaml" 2>/dev/null || MISSING="${MISSING} pyyaml"
python3 -c "import anthropic" 2>/dev/null || MISSING="${MISSING} anthropic"

if [[ -n "$MISSING" ]]; then
    echo "  Missing Python packages:${MISSING}"
    echo "  Install with: pip install${MISSING}"
else
    echo "  All dependencies satisfied"
fi

# Show hook instructions
HOOK_LINE="source \"${SCRIPT_DIR}/hooks/rtt_hook.sh\""
echo ""
echo "=== Setup Complete ==="
echo ""
echo "To activate RTT, add this line to your ~/.bashrc:"
echo ""
echo "  ${HOOK_LINE}"
echo ""

# Offer to add automatically
read -p "Add to ~/.bashrc now? [y/N] " -n 1 -r
echo ""
if [[ $REPLY =~ ^[Yy]$ ]]; then
    if grep -qF "rtt_hook.sh" "${HOME}/.bashrc" 2>/dev/null; then
        echo "Already present in ~/.bashrc — skipping."
    else
        echo "" >> "${HOME}/.bashrc"
        echo "# RTT - Real-Time Terminal Monitoring" >> "${HOME}/.bashrc"
        echo "${HOOK_LINE}" >> "${HOME}/.bashrc"
        echo "Added to ~/.bashrc. Run 'source ~/.bashrc' or open a new terminal."
    fi
fi

echo ""
echo "Usage:"
echo "  New terminals will automatically log commands and evaluate rules."
echo "  rtt_search.py <query>       — search command history"
echo "  rtt_analyze.py              — run offline LLM analysis"
echo "  rtt_benchmark.py            — run detection benchmarks"
