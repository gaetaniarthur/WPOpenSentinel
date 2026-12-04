#!/bin/sh
# Entrypoint da imagem: prepara a pasta de log e segue para o entrypoint oficial. Os mu-plugins da WOSO são instalados
# pelo woso-config-aplicar do host (opção A), não mais a cada start.
set -eu
# Pasta do registro de saída (backlog 040, F2) no volume woso-logs, fora do webroot: só o www-data escreve.
if [ -d /var/log/woso ]; then
  install -d -m 750 -o www-data -g www-data /var/log/woso/saida 2>/dev/null \
    || echo "woso-entrypoint: AVISO: sem a pasta /var/log/woso/saida (registro de saída desligado)" >&2
fi
exec docker-entrypoint.sh "$@"
