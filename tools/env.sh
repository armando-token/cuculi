#!/usr/bin/env bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-auto}"
# Preserve caller-supplied ANTROPIC_DATA_ROOT / HOME isolation when set (for E2E/CI sandboxing).
if [ -n "${ANTROPIC_DATA_ROOT:-}" ]; then
  export ANTROPIC_DATA_ROOT
fi
