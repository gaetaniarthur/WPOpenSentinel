#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2181,SC2319  # PHP entre aspas simples de propósito; $? logo depois do teste
# Testes das regras do nginx do WP OpenSentinel (fase 2) no laboratório (subir.sh antes). O curl chega pela rede do Docker
# (faixa confiável do real_ip), então o X-Forwarded-For simula o IP do visitante. Saída: OK/FALHOU por caso.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
U=http://localhost:8088
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  ($3)"; falhas=$((falhas + 1)); fi; }
req() {  # <ip> <metodo> <caminho> [args curl...] -> "status|cache-control|set-cookie?|corpo-curto"
  local ip="$1" m="$2" p="$3"; shift 3
  curl -s -o .t-corpo -D .t-cab -X "$m" -H "X-Forwarded-For: $ip" -H "X-Forwarded-Proto: https" "$@" "$U$p" >/dev/null
  printf '%s|%s|%s|%s' "$(awk 'NR==1{print $2}' .t-cab)" \
    "$(grep -i '^cache-control:' .t-cab | tr -d '\r' | cut -d' ' -f2- | head -n1)" \
    "$(grep -ci '^set-cookie: woso_portao=' .t-cab)" "$(head -c 40 .t-corpo | tr -d '\r\n')"
}
LOGADO='Cookie: wordpress_logged_in_x=y'
PORT="Cookie: woso_portao=$LAB_PORTAO"

r="$(req 198.51.100.1 GET /)";                          ok "home 200" "$([[ $r == 200* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-login.php)";              ok "wp-login.php sem portão: 404 no-store" "$([[ $r == "404|no-store|0|404 Not Found" ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/WP-LOGIN.PHP')";            ok "WP-LOGIN.PHP (maiúsculas): 404 do portão" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 POST /wp-login.php -d log=a -d pwd=b)"; ok "POST wp-login.php sem portão: 404" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/wp-login.php?action=rp&key=x&login=y')"; ok "ação rp (link de e-mail) passa ao PHP" "$([[ $r != *"404 Not Found"* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/wp-login.php?action=rpx')";  ok "ação parecida (rpx) não passa" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET "/$LAB_SLUG")";               ok "endereço secreto: grava o cookie do portão" "$([[ $r == 200*\|1\|* ]] && echo 1)" "$r"
c="$(grep -i '^set-cookie: woso_portao' .t-cab)"; [[ $c == *"HttpOnly; SameSite=Lax"* ]]; ok "cookie HttpOnly, Secure, SameSite" "$([[ $? == 0 ]] && grep -qi 'Secure' .t-cab && echo 1)" "atributos"
grep -qi '^x-woso-cache: \(HIT\|MISS\)' .t-cab; ok "endereço secreto nunca vai para o cache de página" "$([[ $? != 0 ]] && echo 1)" "$(grep -i x-woso-cache .t-cab)"
r="$(req 198.51.100.1 GET "/$LAB_SLUG?redirect_to=x")";  ok "endereço secreto com query string" "$([[ $r == *\|1\|* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET "/${LAB_SLUG}x")";              ok "slug com sufixo não abre o portão" "$([[ $r == *\|0\|* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-login.php -H "$PORT")";   ok "wp-login.php com o cookie certo chega ao PHP" "$([[ $r != *"404 Not Found"* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-login.php -H "Cookie: woso_portao=${LAB_PORTAO:0:63}$([[ ${LAB_PORTAO: -1} == 0 ]] && echo 1 || echo 0)")"; ok "cookie errado: 404" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"

# Limite do login: 5 seguidos passam (burst), depois 429; outro IP não é afetado.
n429=0; for _ in $(seq 9); do r="$(req 198.51.100.7 POST "/$LAB_SLUG" -d log=a -d pwd=b)"; [[ $r == 429* ]] && n429=$((n429 + 1)); done
ok "POST no endereço secreto: 429 depois do burst ($n429 de 9)" "$([[ $n429 -ge 3 ]] && echo 1)" "$n429"
r="$(req 198.51.100.8 POST "/$LAB_SLUG" -d log=a -d pwd=b)"; ok "outro IP não é afetado pelo limite" "$([[ $r != 429* ]] && echo 1)" "$r"
n429=0; for _ in $(seq 9); do r="$(req 198.51.100.9 GET /)"; [[ $r == 429* ]] && n429=$((n429 + 1)); done
ok "GET comum não entra no limite do login" "$([[ $n429 == 0 ]] && echo 1)" "$n429"

# Enumeração
for p in '/?author=1' '/?author=%201' '/index.php?author=2' '/wp-json/wp/v2/users' '/wp-json/wp/v2/users/1' '/wp-json//wp/v2/users' \
         '/?rest_route=/wp/v2/users' '/?rest_route=%2Fwp%2Fv2%2Fusers' '/?foo=1&rest_route=/wp/v2/users/1' '/WP-JSON/WP/V2/USERS'; do
  r="$(req 198.51.100.1 GET "$p")"; ok "enumeração $p: 404" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"
done
r="$(req 198.51.100.1 GET '/?author=1' -H "$LOGADO")";    ok "?author com cookie de logado passa" "$([[ $r != *"404 Not Found"* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/wp-json/wp/v2/users' -H "$LOGADO")"; ok "REST users com cookie de logado chega ao WordPress" "$([[ $r != *"404 Not Found"* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/wp-json/wp/v2/posts')";      ok "REST posts continua aberta" "$([[ $r == 200* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET '/?s=author')";                ok "busca com 'author' no texto não é bloqueada" "$([[ $r == 200* ]] && echo 1)" "$r"

# Endurecimento: wp-cron de fora, upgrade.php anônimo, versão de plugin.
r="$(req 198.51.100.1 GET /wp-cron.php)";                         ok "wp-cron.php de fora: 403" "$([[ $r == 403* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-admin/upgrade.php)";                ok "upgrade.php anônimo: 404" "$([[ $r == 404\|no-store* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-admin/upgrade.php -H "$LOGADO")";   ok "upgrade.php com cookie de logado chega ao PHP" "$([[ $r != *"404 Not Found"* ]] && echo 1)" "$r"
for p in /wp-content/plugins/akismet/readme.txt /wp-content/plugins/x/README.md /wp-content/themes/t/changelog.txt /wp-content/plugins/x/license.txt; do
  r="$(req 198.51.100.1 GET "$p")"; ok "versão escondida: $p" "$([[ $r == 403* ]] && echo 1)" "$r"
done
r="$(req 198.51.100.1 GET /.well-known/traffic-advice)";        ok "/.well-known/ inexistente: 404 simples (não 403), sem PHP" "$([[ $r == 404* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /.env)";                               ok "arquivo oculto continua 403" "$([[ $r == 403* ]] && echo 1)" "$r"
r="$(req 198.51.100.1 GET /wp-content/uploads/readme.txt)";      ok "uploads/readme.txt não é afetado (404 normal)" "$([[ $r != 403* ]] && echo 1)" "$r"

# Banidos (geo): grava a lista, recarrega, confere.
printf '203.0.113.5 1;\n2001:db8::/32 1;\n' > gaveta/nginx/snippets/woso-banidos.geo
docker compose exec -T nginx nginx -t >/dev/null 2>&1 && docker compose exec -T nginx nginx -s reload >/dev/null 2>&1; sleep 1
r="$(req 203.0.113.5 GET /)";              ok "IP banido: 403 no-store" "$([[ $r == "403|no-store|0|403 Forbidden" ]] && echo 1)" "$r"
r="$(req 203.0.113.5 GET /wp-content/uploads/x.jpg)"; ok "IP banido: 403 também em estático" "$([[ $r == 403* ]] && echo 1)" "$r"
r="$(req 2001:db8::9 GET /)";              ok "IPv6 banido por faixa: 403" "$([[ $r == 403* ]] && echo 1)" "$r"
r="$(req 203.0.113.6 GET /)";              ok "IP vizinho não banido: 200" "$([[ $r == 200* ]] && echo 1)" "$r"
r="$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 203.0.113.5, 198.51.100.1' -H 'X-Forwarded-Proto: https' "$U/")"
ok "IP forjado à esquerda do XFF não engana (vale o último não confiável)" "$([[ $r == 200 ]] && echo 1)" "$r"
grep -qi '^x-frame-options' .t-cab; ok "cabeçalhos de segurança presentes" "$([[ $? == 0 ]] && echo 1)" "-"
# SEO: IP banido que está nas faixas oficiais dos robôs de busca NUNCA recebe o 403 de banido.
printf '203.0.113.0/28 1;
2001:db8:5::/48 1;
' > gaveta/nginx/snippets/woso-robos.geo
docker compose exec -T nginx nginx -t >/dev/null 2>&1 && docker compose exec -T nginx nginx -s reload >/dev/null 2>&1; sleep 1
r="$(req 203.0.113.5 GET /)";              ok "banido mas em faixa de robô de busca: 200 (o nginx não barra)" "$([[ $r == 200* ]] && echo 1)" "$r"
r="$(req 2001:db8:5::7 GET /)";            ok "IPv6 banido por faixa mas em faixa de robô: 200" "$([[ $r == 200* ]] && echo 1)" "$r"
r="$(req 2001:db8:9::7 GET /)";            ok "outro IPv6 banido fora das faixas de robô: continua 403" "$([[ $r == 403* ]] && echo 1)" "$r"
rm -f gaveta/nginx/snippets/woso-robos.geo
rm -f gaveta/nginx/snippets/woso-banidos.geo
docker compose exec -T nginx nginx -s reload >/dev/null 2>&1; sleep 1
r="$(req 203.0.113.5 GET /)";              ok "lista vazia (sem arquivo): ninguém banido" "$([[ $r == 200* ]] && echo 1)" "$r"

rm -f .t-corpo .t-cab
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
