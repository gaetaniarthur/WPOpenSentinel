#!/bin/sh
# Entrypoint da imagem: prepara a pasta de log e segue para o entrypoint oficial. Os mu-plugins da WOSO são instalados
# pelo woso-config-aplicar do host (opção A), não mais a cada start.
set -eu
# Pasta do registro de saída (backlog 040, F2) no volume woso-logs, fora do webroot: só o www-data escreve.
if [ -d /var/log/woso ]; then
  # Apenas o host controla as entradas do diretório. Nunca truncar logs existentes.
  if [ -n "$(find /var/log/woso -maxdepth 0 -type d -user root ! -perm /022 -print)" ]; then
    for nome in csp.log ajax-guarda.log; do
      arq="/var/log/woso/$nome"
      if [ ! -e "$arq" ] && [ ! -L "$arq" ]; then
        if temporario=$(mktemp "/var/log/woso/.log.XXXXXX"); then
          if ! (chown www-data:www-data "$temporario" && chmod 640 "$temporario" && ln -T "$temporario" "$arq"); then
            [ -f "$arq" ] || echo "woso-entrypoint: AVISO: falha ao criar $arq" >&2
          fi
          rm -f "$temporario"
        else
          echo "woso-entrypoint: AVISO: falha ao preparar $arq" >&2
        fi
      fi
    done
  fi
  install -d -m 750 -o www-data -g www-data /var/log/woso/saida 2>/dev/null \
    || echo "woso-entrypoint: AVISO: sem a pasta /var/log/woso/saida (registro de saída desligado)" >&2
fi
exec docker-entrypoint.sh "$@"
