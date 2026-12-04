#!/usr/bin/env bash
# Sobe o laboratório do WP OpenSentinel do zero: gaveta do nginx a partir do repo (com segredos de LAB gerados aqui),
# WordPress instalado pelo WP-CLI, AIOS gratuito com o login renomeado (para testar a convivência) e os mu-plugins
# do repo como root (igual à produção). Uso: testes/lab-guarda/subir.sh [--zerar]   Derrubar: descer.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash no Windows: não converter /usr/... e /var/... dos comandos do container
cd "$(dirname "$0")"
[[ "${1:-}" == --zerar ]] && docker compose down -v --remove-orphans >/dev/null 2>&1 || true
if [[ ! -f .env ]]; then
  ( umask 077
    { echo "LAB_DB_SENHA=$(openssl rand -hex 16)"; echo "LAB_DB_ROOT=$(openssl rand -hex 16)"; echo "LAB_REDIS=$(openssl rand -hex 16)"
    echo "LAB_SLUG=acesso-lab-$(openssl rand -hex 6)"; echo "LAB_PORTAO=$(openssl rand -hex 32)"
    echo "LAB_ADMIN_SENHA=$(openssl rand -hex 12)"; echo "LAB_CHAVE=$(openssl rand -base64 32)"
    echo "LAB_SAL=$(openssl rand -hex 16)"; } > .env
  )
fi
chmod 600 .env
# shellcheck source=/dev/null
. ./.env
rm -rf gaveta && mkdir -p gaveta/nginx/conf.d gaveta/nginx/snippets
# O teste de IP real simula um proxy nesta pilha publicada apenas no loopback.
printf '%s\n' 'set_real_ip_from 172.16.0.0/12;' 'set_real_ip_from 192.168.0.0/16;' > gaveta/nginx/snippets/woso-proxies-confiaveis-lab.conf
cp ../../nginx/default.conf gaveta/nginx/conf.d/default.conf
cp ../../nginx/woso-seguranca.conf ../../nginx/woso-cloudflare-ips.conf gaveta/nginx/snippets/
# Segredos do lab no mesmo formato que o woso-guarda-segredos grava na produção.
if [[ -x ../../host/usr/local/sbin/woso-guarda-segredos ]]; then
  SLUG="$LAB_SLUG" PORTAO="$LAB_PORTAO" CHAVE="$LAB_CHAVE" SAL="$LAB_SAL" SAIDA=gaveta/nginx/snippets     PHP_SAIDA=gaveta/php/guarda.php ../../host/usr/local/sbin/woso-guarda-segredos --gravar-lab
fi
docker compose up -d --build --wait db >/dev/null
docker compose up -d --build
for _ in $(seq 60); do docker compose exec -T wordpress test -f /var/www/html/wp-config.php && break; sleep 2; done
wp() { docker compose exec -T -u www-data wordpress php -d disable_functions= /usr/local/bin/wp "$@"; }
if ! wp core is-installed >/dev/null 2>&1; then
  wp core install --url=http://localhost:8088 --title="Lab Guarda" --admin_user=adminlab \
    --admin_password="$LAB_ADMIN_SENHA" --admin_email=lab@example.test --skip-email >/dev/null
  wp option update users_can_register 0 >/dev/null
  wp user create autor autor@example.test --role=author --user_pass="$LAB_ADMIN_SENHA" >/dev/null
  wp plugin install all-in-one-wp-security-and-firewall --activate >/dev/null 2>&1 || echo "AVISO: AIOS não instalado"
  # Igual à produção: login renomeado no AIOS com o mesmo slug do portão do nginx.
  wp eval "\$c = AIOWPSecurity_Config::get_instance(); \$c->set_value('aiowps_enable_rename_login_page', '1');
    \$c->set_value('aiowps_login_page_slug', '$LAB_SLUG'); \$c->save_config();" >/dev/null 2>&1 || echo "AVISO: slug do AIOS não gravado"
  wp rewrite structure '/%postname%/' >/dev/null
fi
# mu-plugins do repo, dono root (como o woso-config-aplicar faz na produção)
docker compose exec -T -u root wordpress sh -c 'mkdir -p /var/www/html/wp-content/mu-plugins'
for f in ../../wordpress/mu-plugins/*.php; do
  docker compose cp "$f" wordpress:/var/www/html/wp-content/mu-plugins/ >/dev/null
done
docker compose exec -T -u root wordpress sh -c 'chown -R 0:0 /var/www/html/wp-content/mu-plugins && chmod 644 /var/www/html/wp-content/mu-plugins/*.php'
docker compose exec -T -u root wordpress sh -c 'install -d -m 750 -o 0 -g 33 /var/www/html/wp-content/woso-segredos'
[[ -f gaveta/php/guarda.php ]] && docker compose cp gaveta/php/guarda.php wordpress:/var/www/html/wp-content/woso-segredos/guarda.php >/dev/null
docker compose exec -T -u root wordpress sh -c 'f=/var/www/html/wp-content/woso-segredos/guarda.php; [ -f $f ] && chown 0:33 $f && chmod 640 $f; install -d -m 755 -o 0 -g 0 /var/log/woso; touch /var/log/woso/guarda.log; chown 33:33 /var/log/woso/guarda.log; chmod 640 /var/log/woso/guarda.log'
docker compose exec -T nginx nginx -t 2>&1 | tail -1
docker compose exec -T nginx nginx -s reload
echo "lab no ar: http://localhost:8088  (slug do lab: /$LAB_SLUG; senha do adminlab no .env)"
