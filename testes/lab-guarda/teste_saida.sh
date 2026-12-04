#!/usr/bin/env bash
# shellcheck disable=SC2016  # PHP entre aspas simples de propósito
# Testes da lista de destinos por plugin (backlog 071, camada 3) no laboratório (subir.sh e teste_fumaca.sh antes, para
# Elementor e Rank Math instalados): modo relatório não barra nada e registra só o que está fora da lista; modo
# bloquear barra o que está fora e deixa o resto; Elementor e Rank Math nunca são barrados nos destinos deles; custo.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  (${3:-})"; falhas=$((falhas + 1)); fi; }
wpw() { docker compose exec -T -u www-data wordpress wp "$@" 2>&1; }
root() { docker compose exec -T -u root wordpress sh -c "$1"; }
log_tem() { docker compose exec -T wordpress sh -c "grep -c '$1' /var/log/woso/guarda.log 2>/dev/null || true" | tr -cd '0-9'; }
modo() {  # grava o modo no guarda.php do lab (como o woso-guarda-segredos --saida faz na produção)
  root "f=/var/www/html/wp-content/woso-segredos/guarda.php; sed -i -E \"s/, 'saida' => '[a-z]+'//; s/\\);\\s*\$/, 'saida' => '$1' );/\" \$f; grep -c \"'saida' => '$1'\" \$f" >/dev/null
}
# Plugins de teste: um desconhecido e um arquivo dentro da pasta do Rank Math (origem plugin:seo-by-rank-math).
root 'mkdir -p /var/www/html/wp-content/plugins/woso-teste-saida && cat > /var/www/html/wp-content/plugins/woso-teste-saida/woso-teste-saida.php <<"X"
<?php
/* Plugin Name: WOSO teste de saída (laboratório) */
function woso_teste_saida( $url, $metodo = "GET" ) { return wp_remote_request( $url, array( "method" => $metodo, "timeout" => 8 ) ); }
X
cat > /var/www/html/wp-content/plugins/seo-by-rank-math/woso-teste-rm.php <<"X"
<?php
function woso_teste_rm( $url, $metodo = "GET" ) { return wp_remote_request( $url, array( "method" => $metodo, "timeout" => 8 ) ); }
X'
wpw plugin activate woso-teste-saida >/dev/null
res() { wpw eval "require_once WP_PLUGIN_DIR.'/seo-by-rank-math/woso-teste-rm.php'; \$r=$1; echo is_wp_error(\$r) ? 'ERRO:'.\$r->get_error_code() : 'HTTP:'.wp_remote_retrieve_response_code(\$r);" | tail -n1 | tr -d '\r'; }
root ': > /var/log/woso/guarda.log; chown 33:33 /var/log/woso/guarda.log'
wpw transient delete --all >/dev/null

modo relatorio
r="$(res 'woso_teste_saida("https://example.com/")')";        ok "relatório: plugin desconhecido NÃO é barrado" "$([[ $r == HTTP:* ]] && echo 1)" "$r"
ok "relatório: registra saida_fora_da_lista com origem e host" "$([[ $(log_tem '"origem":"plugin:woso-teste-saida","host":"example.com"') -ge 1 ]] && echo 1)"
res 'woso_teste_saida("https://example.com/")' >/dev/null
ok "relatório: mesmo par não repete o evento (1 por hora)" "$([[ $(log_tem 'example.com') == 1 ]] && echo 1)" "$(log_tem example.com)"
r="$(res 'woso_teste_saida("https://api.wordpress.org/core/version-check/1.7/")')"; ok "api.wordpress.org liberado para todos" "$([[ $r == HTTP:200 && $(log_tem 'api.wordpress.org') == 0 ]] && echo 1)" "$r"
r="$(res 'woso_teste_rm("https://www.wikipedia.org/")')";    ok "Rank Math: GET para qualquer site (verificação de links), sem evento" "$([[ $r == HTTP:* && $(log_tem wikipedia) == 0 ]] && echo 1)" "$r"
r="$(res 'woso_teste_rm("https://rankmath.com/")')";          ok "Rank Math: rankmath.com sem evento" "$([[ $r == HTTP:* && $(log_tem '"host":"rankmath.com"') == 0 ]] && echo 1)" "$r"
r="$(res 'wp_remote_get("https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=elementor")')"
ok "núcleo: wordpress.org sem evento" "$([[ $r == HTTP:200 ]] && echo 1)" "$r"
r="$(wpw eval '$d=\Elementor\Api::get_info_data(true); echo is_array($d) ? "elementor-ok" : "elementor-vazio";' | tail -n1 | tr -d '\r')"
ok "Elementor falando com os servidores dele: sem evento" "$([[ $(log_tem '"origem":"plugin:elementor"') == 0 ]] && echo 1)" "$r"

modo bloquear
wpw transient delete --all >/dev/null
r="$(res 'woso_teste_saida("https://example.org/")')";        ok "bloquear: plugin desconhecido é barrado" "$([[ $r == ERRO:woso_saida_bloqueada ]] && echo 1)" "$r"
ok "bloquear: evento com modo bloqueado" "$([[ $(log_tem '"modo":"bloqueado"') -ge 1 ]] && echo 1)"
r="$(res 'woso_teste_rm("https://www.wikipedia.org/")')";    ok "bloquear: Rank Math GET para qualquer site continua" "$([[ $r == HTTP:* ]] && echo 1)" "$r"
r="$(res 'woso_teste_rm("https://evil.example.net/", "POST")')"; ok "bloquear: Rank Math POST para fora da lista é barrado" "$([[ $r == ERRO:woso_saida_bloqueada ]] && echo 1)" "$r"
r="$(res 'woso_teste_saida("https://api.wordpress.org/core/version-check/1.7/")')"; ok "bloquear: api.wordpress.org continua" "$([[ $r == HTTP:200 ]] && echo 1)" "$r"
r="$(res 'wp_remote_get(home_url("/"))')";                    ok "bloquear: o próprio site continua" "$([[ $r == HTTP:* || $r == ERRO:http_request_failed ]] && echo 1)" "$r"
modo relatorio

# Custo: 2.000 passagens pelo filtro (sem rede: só a decisão).
t="$(wpw eval 'require_once WP_PLUGIN_DIR."/seo-by-rank-math/woso-teste-rm.php"; $a=array("method"=>"GET"); $i=microtime(true); for($n=0;$n<2000;$n++){ WOSO_Guarda::filtro_saida(false,$a,"https://rankmath.com/x"); } printf("%.1f", (microtime(true)-$i)/2000*1000000);' | tail -n1 | tr -d '\r')"
ok "custo do filtro por requisição de saída: ${t} µs (meta < 200 µs)" "$(awk -v t="$t" 'BEGIN{print (t+0<200)?1:0}')" "$t"

wpw plugin deactivate woso-teste-saida >/dev/null; root 'rm -rf /var/www/html/wp-content/plugins/woso-teste-saida /var/www/html/wp-content/plugins/seo-by-rank-math/woso-teste-rm.php'
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
