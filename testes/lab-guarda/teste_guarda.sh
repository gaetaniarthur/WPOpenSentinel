#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2181,SC2319  # PHP entre aspas simples de propósito; $? logo depois do teste
# Testes de ponta a ponta do mu-plugin woso-guarda.php no laboratório (subir.sh antes):
#   A) convivência com o AIOS ativo; B) migração do 2FA do AIOS (Simba); C) AIOS desligado: Turnstile, 2FA, isca,
#   antirreplay, códigos de emergência; D) volta o AIOS (estado inicial do lab).
# Usa as chaves de TESTE públicas do Turnstile (sempre passam com token não vazio).
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
# shellcheck source=/dev/null
. ./.env
U=http://localhost:8088
falhas=0
ok() { if [[ "$2" == 1 ]]; then echo "OK      $1"; else echo "FALHOU  $1  (${3:-})"; falhas=$((falhas + 1)); fi; }
wpc() { docker compose exec -T -u www-data wordpress php -d disable_functions= /usr/local/bin/wp "$@" 2>&1; }
log_tem() { docker compose exec -T wordpress sh -c "grep -c '$1' /var/log/woso/guarda.log 2>/dev/null || true" | tr -d '\r'; }
# POST de login. Saída: "status|location|tem-mensagem-generica"
login() {  # <ip> <alvo: slug|wplogin> <usuario> <senha> [campos extras -d ...]
  local ip="$1" alvo="$2" u="$3" p="$4"; shift 4
  local url="$U/$LAB_SLUG/" ck="wordpress_test_cookie=WP%20Cookie%20check"
  [[ "$alvo" == wplogin ]] && { url="$U/wp-login.php"; ck="$ck; woso_portao=$LAB_PORTAO"; }
  curl -s -o .t-corpo -D .t-cab -H "X-Forwarded-For: $ip" -H 'X-Forwarded-Proto: https' -H "Cookie: $ck" \
    --data-urlencode "log=$u" --data-urlencode "pwd=$p" -d 'wp-submit=Entrar&testcookie=1' "$@" "$url"
  printf '%s|%s|%s' "$(awk 'NR==1{print $2}' .t-cab)" "$(grep -i '^location:' .t-cab | tr -d '\r' | sed 's/^[Ll]ocation: //')" \
    "$(grep -c 'não foi possível entrar' .t-corpo)"
}
codigo_atual() {  # TOTP atual do usuário pelo segredo do WP OpenSentinel (só no lab: reflexão para ler o método privado)
  wpc eval '$r=new ReflectionMethod("WOSO_Guarda","decifrar"); $r->setAccessible(true);
    echo WOSO_Guarda::hotp($r->invoke(null, get_user_meta('"$1"',"woso_guarda_totp",true)), (int) floor(time()/30));' | tail -n1 | tr -d '\r'
}
ip_n=10; IP=""; prox() { ip_n=$((ip_n + 1)); IP="5.5.7.$ip_n"; }

echo "== A) convivência (AIOS ativo)"
wpc plugin is-active all-in-one-wp-security-and-firewall >/dev/null || wpc plugin activate all-in-one-wp-security-and-firewall >/dev/null
docker compose exec -T -u root wordpress sh -c ': > /var/log/woso/guarda.log; chown 33:33 /var/log/woso/guarda.log'
zerar_2fa() { wpc eval 'foreach (array("tfa_enable_tfa","tfa_priv_key_64","woso_guarda_totp","woso_guarda_totp_pendente","woso_guarda_totp_passo","woso_guarda_emergencia") as $m) delete_user_meta(1,$m);' >/dev/null; }
zerar_2fa
prox; r="$(login "$IP" slug adminlab "$LAB_ADMIN_SENHA")";        ok "A1 login certo pelo endereço secreto" "$([[ $r == 302\|*wp-admin* ]] && echo 1)" "$r"
ok "A1b evento login_ok no log" "$([[ $(log_tem '"ev":"login_ok"') -ge 1 ]] && echo 1)"
prox; r="$(login "$IP" slug adminlab "$LAB_ADMIN_SENHA" -d woso_site_url=http://spam)"; ok "A2 isca preenchida recusa mesmo com senha certa" "$([[ $r == 200\|* ]] && echo 1)" "$r"
ok "A2b evento motivo isca" "$([[ $(log_tem '"motivo":"isca"') -ge 1 ]] && echo 1)"
prox; r="$(login "$IP" slug Admin qualquer)";                     ok "A3 nome proibido (Admin)" "$([[ $r == 200\|* && $(log_tem nome_proibido) -ge 1 ]] && echo 1)" "$r"
prox; r="$(login "$IP" slug adminlab errada)";                    ok "A4 senha errada: mensagem genérica" "$([[ $r == 200\|\|1 ]] && echo 1)" "$r"
ok "A4b evento motivo senha" "$([[ $(log_tem '"motivo":"senha"') -ge 1 ]] && echo 1)"
prox; r="$(login "$IP" slug naoexiste123 x)";                     ok "A5 usuário inexistente: mesma mensagem, evento próprio" "$([[ $r == 200\|\|1 && $(log_tem usuario_inexistente) -ge 1 ]] && echo 1)" "$r"
grep -q 'woso_codigo_2fa' .t-corpo;                                ok "A6 com AIOS ativo, sem campo de 2FA do Guarda (o do AIOS vale)" "$([[ $? != 0 ]] && echo 1)"
st=$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 5.5.7.90' -H 'X-Forwarded-Proto: https' -H 'Cookie: wordpress_logged_in_falso=x' "$U/?author=1")
ok "A7 ?author com cookie de logado FALSO: 404 pelo PHP" "$([[ $st == 404 ]] && echo 1)" "$st"
curl -s -o .t-corpo -w '' -H 'X-Forwarded-For: 5.5.7.90' -H 'X-Forwarded-Proto: https' -H 'Cookie: wordpress_logged_in_falso=x' "$U/wp-json/wp/v2/users"
ok "A8 REST users com cookie falso: rota não existe" "$(grep -q rest_no_route .t-corpo && echo 1)" "$(head -c 120 .t-corpo)"
curl -s -o .t-corpo -D .t-cab -H 'X-Forwarded-For: 5.5.7.91' -H 'X-Forwarded-Proto: http' "$U/"
ok "A9 sem meta generator do WordPress" "$(grep -qi 'name="generator" content="WordPress' .t-corpo || echo 1)"
ok "A9b sem X-Pingback" "$(grep -qi '^x-pingback' .t-cab || echo 1)"
prox; r="$(login "$IP" slug adminlab "$LAB_ADMIN_SENHA" -d rememberme=forever)"
# valor do cookie: usuario|EXPIRACAO|token|hmac (a expiração que o servidor confere; o "expires" do navegador soma 12 h de folga)
expc=$(grep -i '^set-cookie: wordpress_logged_in' .t-cab | head -1 | cut -d';' -f1 | cut -d= -f2- | sed 's/%7C/|/gI' | cut -d'|' -f2)
seg=$(( ${expc:-0} - $(date +%s) ))
ok "A10 sessão de 4 h no servidor mesmo com 'lembrar' (${seg}s)" "$([[ $seg -gt 13000 && $seg -le 14500 ]] && echo 1)" "$expc"

wpc user create semrole semrole@example.test --user_pass="$LAB_ADMIN_SENHA" >/dev/null 2>&1; wpc user set-role semrole "" >/dev/null 2>&1
wpc eval '$u=get_user_by("login","semrole"); $u->set_role("");' >/dev/null
prox; r="$(login "$IP" slug semrole "$LAB_ADMIN_SENHA")";         ok "A11 conta sem papel não entra (senha certa)" "$([[ $r == 200\|* && $(log_tem sem_papel) -ge 1 ]] && echo 1)" "$r"
v="$(wpc eval '$u=get_user_by("login","semrole"); $_COOKIE[LOGGED_IN_COOKIE]=wp_generate_auth_cookie($u->ID,time()+3600,"logged_in"); wp_set_current_user(0); echo "uid=", (int) apply_filters("determine_current_user", false);' | tail -n1 | tr -d '\r')"
ok "A12 cookie válido de conta sem papel vira anônimo" "$([[ $v == uid=0 ]] && echo 1)" "$v"
v="$(wpc eval '$_COOKIE[LOGGED_IN_COOKIE]=wp_generate_auth_cookie(1,time()+3600,"logged_in"); wp_set_current_user(0); echo "uid=", (int) apply_filters("determine_current_user", false);' | tail -n1 | tr -d '\r')"
ok "A12b cookie do admin continua valendo" "$([[ $v == uid=1 ]] && echo 1)" "$v"
wpc user delete semrole --yes >/dev/null 2>&1

echo "== B) migração do 2FA do AIOS"
wpc eval 'global $simba_two_factor_authentication; $t=$simba_two_factor_authentication->get_controller("totp");
  delete_user_meta(1,"tfa_priv_key_64"); $t->addPrivateKey(1); update_user_meta(1,"tfa_enable_tfa",true);
  update_user_meta(1,"tfa_algorithm_type","totp"); echo "simba ok";' | tail -n1 >/dev/null
r="$(wpc woso-guarda migrar_2fa 1 --forcar)";                     ok "B1 migração confere o código com o do AIOS e grava" "$([[ $r == *"migrado"* ]] && echo 1)" "$r"
m="$(wpc user meta get 1 woso_guarda_totp | tail -n1)";            ok "B2 segredo guardado cifrado (v1:, não legível)" "$([[ $m == v1:* && ${#m} -gt 40 ]] && echo 1)" "${m:0:8}"
r="$(wpc woso-guarda migrar_2fa 1)";                               ok "B3 segunda migração sem --forcar é recusada" "$([[ $r == *"já tem 2FA"* ]] && echo 1)" "$r"
r="$(wpc woso-guarda estado)";                                     ok "B4 estado: admin com 2FA, AIOS em convivência" "$([[ $r == *convivência* && $r == *sim* ]] && echo 1)" "$r"

echo "== C) AIOS desligado: o WP OpenSentinel assume"
wpc plugin deactivate all-in-one-wp-security-and-firewall >/dev/null
T=(-d cf-turnstile-response=XXXX.DUMMY.TOKEN.XXXX)
curl -s -o .t-corpo -H 'X-Forwarded-For: 5.5.7.92' -H 'X-Forwarded-Proto: https' -H "Cookie: woso_portao=$LAB_PORTAO" "$U/wp-login.php"
ok "C0 tela de login com isca e Turnstile (caixa larga para ele), sem o campo do 2FA" "$(! grep -q woso_codigo_2fa .t-corpo && grep -q woso_site_url .t-corpo && grep -q cf-turnstile .t-corpo && grep -q '#login{width:360px' .t-corpo && echo 1)"
# 2FA em duas telas (como no AIOS): usuário e senha certos levam à tela do código; sessão só depois do código certo.
etapa() { curl -s -o .t-corpo -D .t-cab -H "X-Forwarded-For: $1" -H 'X-Forwarded-Proto: https' -H "Cookie: woso_portao=$LAB_PORTAO" "${@:3}" "$U/wp-login.php?action=woso_2fa&woso_t=$2"
  printf '%s|%s' "$(awk 'NR==1{print $2}' .t-cab)" "$(grep -i '^location:' .t-cab | tr -d '\r' | sed 's/^[Ll]ocation: //')"; }
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}")"; tk="$(sed -nE 's/.*woso_t=([0-9a-f]{32}).*/\1/p' <<<"$r")"
ok "C1 senha certa sem código: vai para a tela do código, sem sessão" "$([[ $r == 302\|*action=woso_2fa* && ${#tk} == 32 ]] && ! grep -qi 'set-cookie: wordpress_logged_in' .t-cab && echo 1)" "$r"
r="$(etapa "$IP" "$tk")"
ok "C1b tela do código: só o campo do código (sem usuário nem senha)" "$([[ $r == 200\|* ]] && grep -q 'name="woso_codigo_2fa"' .t-corpo && ! grep -q 'name="pwd"' .t-corpo && echo 1)" "$r"
r="$(etapa 5.5.9.9 "$tk")";                         ok "C1c a etapa não vale de outro IP" "$([[ $r == 302\|*woso_2fa=expirou* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}")"; tk="$(sed -nE 's/.*woso_t=([0-9a-f]{32}).*/\1/p' <<<"$r")"
r="$(etapa "$IP" "$tk" -d woso_t="$tk" -d woso_codigo_2fa=000000)"
ok "C1d código errado: fica na tela com erro e registra a falha" "$([[ $r == 200\|* ]] && grep -q 'código incorreto' .t-corpo && [[ $(log_tem '"motivo":"2fa"') -ge 1 ]] && echo 1)" "$r"
r="$(etapa "$IP" "$tk" -d woso_t="$tk" -d "woso_codigo_2fa=$(codigo_atual 1)")"
ok "C1e código certo: entra (sessão criada, vai para o admin)" "$([[ $r == 302\|*wp-admin* ]] && grep -qi 'set-cookie: wordpress_logged_in' .t-cab && echo 1)" "$r"
r="$(etapa "$IP" "$tk" -d woso_t="$tk" -d woso_codigo_2fa=123456)"; ok "C1f etapa usada não vale de novo" "$([[ $r == 302\|*woso_2fa=expirou* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}")"; tk="$(sed -nE 's/.*woso_t=([0-9a-f]{32}).*/\1/p' <<<"$r")"
for _ in 1 2 3 4; do etapa "$IP" "$tk" -d woso_t="$tk" -d woso_codigo_2fa=000000 >/dev/null; done
r="$(etapa "$IP" "$tk" -d woso_t="$tk" -d woso_codigo_2fa=000000)"; ok "C1g cinco códigos errados: volta ao começo" "$([[ $r == 302\|*woso_2fa=expirou* ]] && echo 1)" "$r"
sleep 31   # o código certo de C1e não pode ser reusado (antirreplay); espera o próximo passo de 30 s
c="$(codigo_atual 1)"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" -d "woso_codigo_2fa=$c")"; ok "C2 código certo sem token do Turnstile: recusado" "$([[ $r == 200\|* && $(log_tem '"motivo":"captcha"') -ge 1 ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=$c")"; ok "C3 senha + 2FA + Turnstile: entra" "$([[ $r == 302\|*wp-admin* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=$c")"; ok "C4 mesmo código de novo (replay): recusado" "$([[ $r == 200\|* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=000000")"; ok "C5 código errado: recusado" "$([[ $r == 200\|* ]] && echo 1)" "$r"
em="$(wpc eval '$r=new ReflectionMethod("WOSO_Guarda","novos_codigos_emergencia"); $r->setAccessible(true); echo $r->invoke(null,1)[0];' | tail -n1 | tr -d '\r')"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=$em")"; ok "C6 código de emergência entra" "$([[ $r == 302\|* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=$em")"; ok "C7 código de emergência usado não vale de novo" "$([[ $r == 200\|* ]] && echo 1)" "$r"
prox; r="$(login "$IP" wplogin autor "$LAB_ADMIN_SENHA" "${T[@]}")";      ok "C8 usuário sem 2FA (autor) entra com senha + Turnstile" "$([[ $r == 302\|* ]] && echo 1)" "$r"
wpc user create admin2 admin2@example.test --role=administrator --user_pass="$LAB_ADMIN_SENHA" >/dev/null 2>&1
prox; r="$(login "$IP" wplogin admin2 "$LAB_ADMIN_SENHA" "${T[@]}")"; ok "C8b administrador sem 2FA não entra" "$([[ $r == 200\|* && $(log_tem '"recusado":1') -ge 1 ]] && echo 1)" "$r"
lib="$(wpc woso-guarda permitir_sem_2fa "$(wpc user get admin2 --field=ID | tail -n1 | tr -d '\r')")"
prox; r="$(login "$IP" wplogin admin2 "$LAB_ADMIN_SENHA" "${T[@]}")"; ok "C8c liberado pelo servidor por 30 min: entra para configurar o 2FA" "$([[ $r == 302\|* ]] && echo 1)" "$r $lib"
wpc user delete admin2 --yes --reassign=1 >/dev/null 2>&1
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=$(codigo_atual 1)" -d woso_site_url=x)"; ok "C9 isca vence até senha + 2FA certos" "$([[ $r == 200\|* ]] && echo 1)" "$r"
mv_chave() { docker compose exec -T -u root wordpress sh -c "mv /var/www/html/wp-content/woso-segredos/guarda.php /var/www/html/wp-content/woso-segredos/$1"; }
mv_chave x.bak; sleep 1
prox; r="$(login "$IP" wplogin adminlab "$LAB_ADMIN_SENHA" "${T[@]}" -d "woso_codigo_2fa=123456")"; ok "C10 sem a chave da cifra: admin com 2FA NÃO entra (falha fechada)" "$([[ $r == 200\|* && $(log_tem erro_2fa) -ge 1 ]] && echo 1)" "$r"
docker compose exec -T -u root wordpress sh -c "mv /var/www/html/wp-content/woso-segredos/x.bak /var/www/html/wp-content/woso-segredos/guarda.php"
st=$(curl -s -o .t-corpo -w '%{http_code}' -H 'X-Forwarded-For: 5.5.7.93' -H 'X-Forwarded-Proto: https' -H "Cookie: woso_portao=$LAB_PORTAO" \
  --data-urlencode 'user_login=adminlab' -d 'cf-turnstile-response=' "$U/wp-login.php?action=lostpassword")
ok "C11 senha perdida sem Turnstile: recusado" "$([[ $st == 200 ]] && grep -q 'não foi possível' .t-corpo && echo 1)" "$st"

echo "== D) volta o AIOS (estado do lab)"
wpc plugin activate all-in-one-wp-security-and-firewall >/dev/null
zerar_2fa
prox; r="$(login "$IP" slug adminlab "$LAB_ADMIN_SENHA")"
ok "D1 AIOS de volta (2FA zerado): login pelo endereço secreto entra" "$([[ $r == 302\|* ]] && echo 1)" "$r"
docker compose exec -T wordpress sh -c 'tail -n 3 /var/log/woso/guarda.log' | sed -E 's/"ip":"[^"]+"/"ip":"…"/' | cut -c1-160
rm -f .t-corpo .t-cab
echo "RESULTADO: $([[ $falhas == 0 ]] && echo 'todos os casos passaram' || echo "$falhas caso(s) falharam")"
exit $(( falhas > 0 ))
