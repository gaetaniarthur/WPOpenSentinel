#!/usr/bin/env bash
# shellcheck disable=SC2016  # PHP entre aspas simples de propósito
# Ensaio da fase 5 no laboratório (subir.sh antes): "woso-guarda-segredos --modo guarda" + AIOS desligado; o endereço
# secreto passa a ser atendido pelo nginx (cookie + 302 para /wp-login.php, que mostra 2FA, Turnstile e isca); depois
# a volta (--modo aios + AIOS ativo). Saída: OK/FALHOU por caso.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
U=http://localhost:8088
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  (${3:-})"; falhas=$((falhas + 1)); fi; }
wpc() { docker compose exec -T -u www-data wordpress php -d disable_functions= /usr/local/bin/wp "$@" 2>&1; }
modo() { SAIDA=gaveta/nginx/snippets SEM_NGINX=1 ../../host/usr/local/sbin/woso-guarda-segredos --modo "$1" 2>/dev/null; docker compose exec -T nginx sh -c 'nginx -t -q && nginx -s reload' 2>/dev/null; }
H=(-H 'X-Forwarded-Proto: https')

modo guarda >/dev/null
ok "1 nginx aceita o modo guarda (nginx -t)" "$(docker compose exec -T nginx nginx -t -q 2>/dev/null && echo 1)"
wpc plugin deactivate all-in-one-wp-security-and-firewall >/dev/null
curl -s -o /dev/null -D .t-cab "${H[@]}" -H 'X-Forwarded-For: 5.5.0.1' "$U/$LAB_SLUG/?redirect_to=%2Fwp-admin%2F"
ok "2 endereço secreto: 302 para /wp-login.php com redirect_to" "$(grep -qi '^location: /wp-login.php?redirect_to=%2Fwp-admin%2F' .t-cab && echo 1)" "$(head -1 .t-cab)"
ok "3 grava o cookie do portão, sem cache" "$(grep -qi '^set-cookie: woso_portao=' .t-cab && grep -qi 'no-store' .t-cab && echo 1)"
curl -s -o .t-corpo "${H[@]}" -H 'X-Forwarded-For: 5.5.0.1' -H "Cookie: woso_portao=$LAB_PORTAO" "$U/wp-login.php"
ok "4 formulário do Guarda: Turnstile e isca, 2FA só na 2ª tela (gerenciador de senha)" "$(! grep -q woso_codigo_2fa .t-corpo && grep -q cf-turnstile .t-corpo && grep -q woso_site_url .t-corpo && grep -q '#login{width:360px' .t-corpo && echo 1)"
st=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" -H 'X-Forwarded-For: 5.5.0.1' "$U/wp-login.php")
ok "5 wp-login.php sem cookie continua 404" "$([[ $st == 404 ]] && echo 1)" "$st"
modo aios >/dev/null
wpc plugin activate all-in-one-wp-security-and-firewall >/dev/null
curl -s -o .t-corpo -D .t-cab "${H[@]}" -H 'X-Forwarded-For: 5.5.0.3' "$U/$LAB_SLUG/"
ok "6 volta: modo aios + AIOS ativo, o slug mostra o login do AIOS" "$(grep -q '^HTTP/1.1 200' .t-cab && grep -q loginform .t-corpo && echo 1)" "$(head -1 .t-cab)"
rm -f .t-cab .t-corpo
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
