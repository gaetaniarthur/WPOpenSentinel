#!/usr/bin/env bash
# Roda os testes do sentinela num container descartável (Python 3.12, a mesma versão do host), sem rede, com o repo
# montado só leitura. Uso: testes/sentinela/rodar.sh  (de qualquer máquina com Docker)
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })"
MSYS_NO_PATHCONV=1 docker run --rm --network none -v "$repo:/repo:ro" python:3.12-slim \
  sh -c 'apt-get -qq install -y bsdutils >/dev/null 2>&1 || true; python3 /repo/testes/sentinela/teste_sentinela.py'
