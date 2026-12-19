#!/bin/sh
# Emit full uci config as a flat key=value text blob (one per line).
echo "=== wireless ==="
uci show wireless 2>/dev/null
echo "=== network ==="
uci show network 2>/dev/null
echo "=== system ==="
uci show system 2>/dev/null
