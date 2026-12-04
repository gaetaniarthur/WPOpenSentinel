#!/usr/bin/env bash
# shellcheck disable=SC2016  # PHP entre aspas simples de propósito
# Teste de fumaça no laboratório com Elementor e Rank Math (versões gratuitas do wordpress.org): depois de qualquer
# endurecimento de PHP, nginx ou container, confere que página do Elementor, editor do Elementor, telas do Rank Math,
# sitemap, mídia, cron e REST continuam funcionando e que o log do PHP não mostra função desligada nem erro fatal.
# Uso: testes/lab-guarda/teste_fumaca.sh  (subir.sh antes)
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
U=http://localhost:8088
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  (${3:-})"; falhas=$((falhas + 1)); fi; }
wpc() { docker compose exec -T -u www-data wordpress php -d disable_functions= /usr/local/bin/wp "$@" 2>&1; }
wpw() { docker compose exec -T -u www-data wordpress wp "$@" 2>&1; }   # WP-CLI com o php.ini da produção
H=(-H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 5.5.20.1')
inicio="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

for p in elementor seo-by-rank-math; do
  wpc plugin is-installed "$p" >/dev/null || wpc plugin install "$p" >/dev/null
  wpc plugin activate "$p" >/dev/null
done
# Rank Math recém-instalado esconde painel e módulos até o cadastro: pula o cadastro, como faria quem configura.
wpc option update rank_math_registration_skip 1 >/dev/null
wpc rewrite flush >/dev/null
ok "Elementor e Rank Math ativos" "$(wpc plugin is-active elementor >/dev/null && wpc plugin is-active seo-by-rank-math >/dev/null && echo 1)"

# Página feita no Elementor (um título e um texto), como o editor grava.
pid="$(wpc post list --post_type=page --name=fumaca-elementor --field=ID | tail -n1 | tr -d '\r')"
if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
  pid="$(wpc post create --post_type=page --post_status=publish --post_title='Fumaça Elementor' --post_name=fumaca-elementor --porcelain | tail -n1 | tr -d '\r')"
fi
wpc eval '$id='"$pid"'; update_post_meta($id,"_elementor_edit_mode","builder"); update_post_meta($id,"_elementor_template_type","wp-page");
  update_post_meta($id,"_elementor_data", wp_slash(wp_json_encode(array(array("id"=>"a1b2c3d","elType"=>"container","settings"=>array(),"elements"=>array(
    array("id"=>"e4f5a6b","elType"=>"widget","widgetType"=>"heading","settings"=>array("title"=>"Titulo da fumaca"),"elements"=>array()),
    array("id"=>"c7d8e9f","elType"=>"widget","widgetType"=>"text-editor","settings"=>array("editor"=>"<p>Texto da fumaca</p>"),"elements"=>array())))))));
  \Elementor\Plugin::$instance->files_manager->clear_cache(); echo "ok";' >/dev/null
curl -s -o .t-corpo -w '%{http_code}' "${H[@]}" "$U/fumaca-elementor/?sem-cache=$$" > .t-st   # query string: fora do cache de página
ok "página do Elementor abre e renderiza os widgets" "$([[ $(cat .t-st) == 200 ]] && grep -q 'elementor-widget-heading' .t-corpo && grep -q 'Titulo da fumaca' .t-corpo && echo 1)" "$(cat .t-st)"
n_css="$(docker compose exec -T wordpress sh -c "ls /var/www/html/wp-content/uploads/elementor/css/ 2>/dev/null | grep -c post-$pid" | tr -cd '0-9')"
ok "CSS do Elementor gerado em uploads" "$([[ ${n_css:-0} -gt 0 ]] && echo 1)" "$n_css"

# Admin: login pelo endereço secreto (AIOS em convivência) e telas do Elementor e do Rank Math.
rm -f .t-jar
curl -s -o /dev/null -c .t-jar "${H[@]}" "$U/$LAB_SLUG/"
curl -s -o /dev/null -b .t-jar -c .t-jar "${H[@]}" -b 'wordpress_test_cookie=WP%20Cookie%20check' --data-urlencode log=adminlab \
  --data-urlencode "pwd=$LAB_ADMIN_SENHA" -d 'wp-submit=Entrar&testcookie=1' "$U/$LAB_SLUG/"
CK=$(awk '$6 ~ /^wordpress_/ {printf "%s=%s; ", $6, $7}' .t-jar)
adm() { curl -s -o .t-corpo -w '%{http_code}' "${H[@]}" -H "Cookie: $CK" "$U$1"; }
adm /wp-admin/ >/dev/null
st=$(adm "/wp-admin/post.php?post=$pid&action=elementor"); ok "editor do Elementor carrega" "$([[ $st == 200 ]] && grep -q 'elementor-editor' .t-corpo && echo 1)" "$st"
st=$(adm "/wp-admin/admin.php?page=elementor"); ok "configurações do Elementor" "$([[ $st == 200 ]] && echo 1)" "$st"
st=$(adm "/wp-admin/admin.php?page=elementor-system-info"); ok "info do sistema do Elementor" "$([[ $st == 200 ]] && echo 1)" "$st"
st=$(adm "/wp-admin/admin.php?page=rank-math"); ok "painel do Rank Math" "$([[ $st == 200 || $st == 302 ]] && echo 1)" "$st"
st=$(adm "/wp-admin/admin.php?page=rank-math-options-general"); ok "configurações do Rank Math" "$([[ $st == 200 || $st == 302 ]] && echo 1)" "$st"
st=$(adm "/wp-admin/post.php?post=$pid&action=edit"); ok "edição clássica da página (metabox do Rank Math)" "$([[ $st == 200 ]] && echo 1)" "$st"
st=$(adm "/wp-admin/upload.php"); ok "biblioteca de mídia" "$([[ $st == 200 ]] && echo 1)" "$st"

# Front: sitemap do Rank Math, REST, home, 404, upload de mídia e cron pelo WP-CLI com o php.ini da produção.
st=$(curl -s -o .t-corpo -w '%{http_code}' "${H[@]}" "$U/sitemap_index.xml?sem-cache=$$"); ok "sitemap do Rank Math" "$([[ $st == 200 ]] && grep -q 'sitemap' .t-corpo && echo 1)" "$st"
st=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" "$U/wp-json/wp/v2/pages?per_page=1"); ok "REST pública de páginas" "$([[ $st == 200 ]] && echo 1)" "$st"
st=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" "$U/"); ok "home" "$([[ $st == 200 ]] && echo 1)" "$st"
st=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" "$U/nao-existe-$$"); ok "404 do WordPress" "$([[ $st == 404 ]] && echo 1)" "$st"
printf 'P5\n2 2\n255\n\0\0\0\0\0\0\0\0\0\0\0\0' > .t-img.pgm
docker compose cp .t-img.pgm wordpress:/tmp/fumaca.pgm >/dev/null 2>&1
m="$(wpw eval 'echo function_exists("imagecreatefromstring") ? "gd" : "sem-gd";' | tail -n1)"
ok "GD/Imagick disponíveis (miniaturas de mídia)" "$([[ $m == gd ]] && echo 1)" "$m"
r="$(wpw cron event run --due-now 2>&1 | tail -n1)"; ok "cron pelo WP-CLI com o php.ini da produção" "$([[ $r == *Success* || $r == *Executed* ]] && echo 1)" "$r"
r="$(wpw eval 'echo session_start() ? "sessao-ok" : "sessao-falhou";' | tail -n1)"; ok "sessão PHP (cookies seguros) funciona" "$([[ $r == *sessao-ok* ]] && echo 1)" "$r"

# Log do PHP: nenhuma função desligada chamada, nenhum erro fatal desde o início do teste.
log="$(docker compose logs --since "$inicio" wordpress 2>&1)"
ok "log do PHP sem 'disabled for security reasons'" "$(grep -q 'has been disabled for security reasons' <<<"$log" || echo 1)" "$(grep -m2 'disabled for security' <<<"$log")"
ok "log do PHP sem erro fatal" "$(grep -qiE 'PHP Fatal|Uncaught' <<<"$log" || echo 1)" "$(grep -m2 -iE 'Fatal|Uncaught' <<<"$log")"
rm -f .t-corpo .t-st .t-jar .t-img.pgm
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
