#!/usr/bin/env bash
# Testes do alerta de saída (backlog 071, camada 1) num container descartável (Python 3.12 como no host), sem rede.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })"
MSYS_NO_PATHCONV=1 docker run --rm --network none -v "$repo:/repo:ro" python:3.12-slim python3 /repo/testes/saida/teste_alerta.py
