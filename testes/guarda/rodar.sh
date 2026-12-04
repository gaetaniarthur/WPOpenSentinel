#!/usr/bin/env bash
# Testes do banidor do WP OpenSentinel num container descartável (Python 3.12 como no host), sem rede, repo só leitura.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })"
MSYS_NO_PATHCONV=1 docker run --rm --network none -v "$repo:/repo:ro" python:3.12-slim sh -ec 'python3 /repo/testes/guarda/teste_banidor.py; python3 -B /repo/testes/guarda/teste_recarga.py'
