#!/usr/bin/env bash
# Derruba o laboratório do WP OpenSentinel e apaga os volumes (saída limpa: nenhum container nem volume do lab sobra).
set -euo pipefail
cd "$(dirname "$0")"
docker compose down -v --remove-orphans
rm -rf gaveta .env
