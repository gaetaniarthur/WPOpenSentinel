#!/usr/bin/env bash
# Testes da CSP em modo relatório no laboratório (subir.sh antes): o cabeçalho só nas
# páginas HTML do site, nunca no admin, REST, login, endereço secreto ou pré-visualização do Elementor; nunca a CSP
# que bloqueia; o coletor grava só o essencial, recusa lixo e tem limite por IP.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
U=http://localhost:8088
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  (${3:-})"; falhas=$((falhas + 1)); fi; }
cab() { curl -s -o /dev/null -D - -H 'X-Forwarded-Proto: https' -H "X-Forwarded-For: ${2:-5.5.30.1}" "${@:3}" "$U$1" | tr -d '\r'; }
tem_csp() { cab "$@" | grep -ci '^content-security-policy-report-only:'; }

# Amostra de 20%: em 60 pedidos, alguns levam o cabeçalho e a maioria não.
conta() { local n=0 i; for i in $(seq 60); do [[ $(tem_csp "$1$i") == 1 ]] && n=$((n + 1)); done; echo "$n"; }
n="$(conta '/?x=')"; ok "home (HTML): CSP em modo relatório numa amostra dos pedidos ($n de 60)" "$([[ $n -ge 2 && $n -le 30 ]] && echo 1)" "$n"
n=0; for _ in $(seq 60); do [[ $(tem_csp '/') == 1 ]] && n=$((n + 1)); done
ok "home do cache de página também leva o cabeçalho, na mesma amostra ($n de 60)" "$([[ $n -ge 2 && $n -le 30 ]] && echo 1)" "$n"
c="$(cab '/?x=2')"; ok "nunca a CSP que bloqueia" "$(grep -qi '^content-security-policy:' <<<"$c" || echo 1)"
p=""; for i in $(seq 80); do p="$(cab "/?y=$i" | grep -i '^content-security-policy-report-only:')"; [[ -n $p ]] && break; done
ok "política com report-uri do coletor, object-src none e frame-ancestors" "$([[ $p == *"report-uri /wp-json/woso-guarda/v1/csp"* && $p == *"object-src 'none'"* && $p == *"frame-ancestors 'self'"* ]] && echo 1)" "${p:0:120}"
ok "REST (JSON): sem CSP" "$([[ $(tem_csp '/wp-json/wp/v2/pages?per_page=1') == 0 ]] && echo 1)"
ok "sitemap do Rank Math (XML): sem CSP" "$([[ $(tem_csp "/sitemap_index.xml?v=$$") == 0 ]] && echo 1)"
ok "endereço secreto do login: sem CSP" "$([[ $(tem_csp "/$LAB_SLUG/") == 0 ]] && echo 1)"
ok "pré-visualização do Elementor: sem CSP" "$([[ $(tem_csp '/?p=1&elementor-preview=1&ver=1') == 0 ]] && echo 1)"
ok "admin: sem CSP" "$([[ $(tem_csp '/wp-admin/admin-ajax.php') == 0 ]] && echo 1)"

docker compose exec -T -u root wordpress sh -c ': > /var/log/woso/csp.log; chown 33:33 /var/log/woso/csp.log' 2>/dev/null
st=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 5.5.30.2' -H 'Content-Type: application/csp-report' \
  --data '{"csp-report":{"document-uri":"https://site/pagina/?q=segredo","violated-directive":"script-src-elem","effective-directive":"script-src-elem","blocked-uri":"https://evil.example.com/x.js?token=abc"}}' \
  "$U/wp-json/woso-guarda/v1/csp")
l="$(docker compose exec -T wordpress tail -n1 /var/log/woso/csp.log | tr -d '\r')"
ok "coletor aceita (204) e grava diretiva, host e caminho" "$([[ $st == 204 && $l == *'"dir":"script-src-elem"'* && $l == *'"host":"evil.example.com"'* && $l == *'"pag":"/pagina/"'* ]] && echo 1)" "$st $l"
ok "coletor não grava query string nem token" "$([[ $l != *segredo* && $l != *token* ]] && echo 1)" "$l"
curl -s -o /dev/null -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 5.5.30.3' --data 'lixo<script>' "$U/wp-json/woso-guarda/v1/csp"
head -c 9000 /dev/zero | tr '\0' 'a' > .t-grande
curl -s -o /dev/null -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 5.5.30.3' --data-binary @.t-grande "$U/wp-json/woso-guarda/v1/csp"; rm -f .t-grande
n="$(docker compose exec -T wordpress sh -c 'wc -l < /var/log/woso/csp.log' | tr -cd '0-9')"
ok "lixo e corpo grande não são gravados" "$([[ $n == 1 ]] && echo 1)" "$n linhas"
n429=0; for _ in $(seq 40); do s=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 5.5.30.9' -H 'Content-Type: application/csp-report' --data '{"csp-report":{"blocked-uri":"inline","violated-directive":"script-src"}}' "$U/wp-json/woso-guarda/v1/csp"); [[ $s == 429 ]] && n429=$((n429 + 1)); done
ok "limite por IP no coletor ($n429 de 40 recusados com 429)" "$([[ $n429 -ge 10 ]] && echo 1)" "$n429"
st=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' "$U/wp-json/woso-guarda/v1/csp")
ok "GET no coletor não existe" "$([[ $st == 404 ]] && echo 1)" "$st"
# Custo: o coletor responde antes de o WordPress carregar plugins e tema.
med() { local tot=0 t i; for i in $(seq 15); do t=$(curl -s -o /dev/null -w '%{time_total}' -H 'X-Forwarded-Proto: https' -H "X-Forwarded-For: 5.5.31.$i" "$@"); tot=$(awk -v a="$tot" -v b="$t" 'BEGIN{print a+b}'); done; awk -v a="$tot" 'BEGIN{printf "%.1f", a/15*1000}'; }
tc="$(med -H 'Content-Type: application/csp-report' --data '{"csp-report":{"blocked-uri":"inline","violated-directive":"script-src"}}' "$U/wp-json/woso-guarda/v1/csp")"
tr="$(med "$U/wp-json/wp/v2/types")"
ok "coletor custa menos que uma chamada REST comum (${tc} ms contra ${tr} ms)" "$(awk -v a="$tc" -v b="$tr" 'BEGIN{print (a < b * 1.3) ? 1 : 0}')" "$tc $tr"   # folga de 30%: medição curta, sujeita a ruído
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
