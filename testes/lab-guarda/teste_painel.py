#!/usr/bin/env python3
"""Teste do painel "Segurança" 2.0 (WO OpenSentinel) no laboratório: seções, edição travada até o código 2FA, pedidos
aplicados pelo banidor (num container Linux com o docker CLI, como no host), opções do site com efeito real (REST, feeds,
manutenção, cópia, senha mínima, spam, cadastro), regras do nginx valendo de verdade, sessões, exportar/importar,
padrões, trava de códigos errados e permissões. Uso: python testes/lab-guarda/teste_painel.py (subir.sh antes)."""
import base64, hashlib, hmac, json, os, re, struct, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(AQUI))
ENV = dict(l.strip().split("=", 1) for l in open(os.path.join(AQUI, ".env")) if "=" in l)
U, falhas = "http://localhost:8088", 0
SEGREDO = b"12345678901234567890"                  # segredo TOTP de teste (RFC 6238)
AMB = dict(os.environ, MSYS_NO_PATHCONV="1")


def caso(nome, cond, det=""):
    global falhas
    print(("OK      " if cond else "FALHOU  ") + nome + ("" if cond else f"  ({str(det)[:400]})"))
    falhas += 0 if cond else 1


def dc(*a, usuario="root"):
    return subprocess.run(["docker", "compose", "exec", "-T", "-u", usuario, "wordpress", *a], cwd=AQUI,
                          capture_output=True, text=True, env=AMB).stdout


def wpc(*a):
    return dc("php", "-d", "disable_functions=", "/usr/local/bin/wp", *a, usuario="www-data")


def totp(passo=None):
    passo = int(time.time() // 30) if passo is None else passo
    h = hmac.new(SEGREDO, struct.pack(">Q", passo), hashlib.sha1).digest()
    o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def banidor():
    repo = subprocess.run(["bash", "-c", "cd '%s' && pwd -W" % REPO.replace("\\", "/")], capture_output=True, text=True).stdout.strip() or REPO
    if not subprocess.run(["docker", "image", "inspect", "woso-banidor-teste"], capture_output=True).returncode == 0:
        subprocess.run(["docker", "build", "-q", "-t", "woso-banidor-teste", "-"], input="FROM docker:29-cli\nRUN apk add --no-cache python3 util-linux\n",
                       text=True, capture_output=True)
    return subprocess.run(["docker", "run", "--rm", "-v", "//var/run/docker.sock:/var/run/docker.sock", "-v", f"{repo}:/repo",
                           "-v", "woso-lab-guarda_woso-logs:/logs", "-e", "PROJETO=woso-lab-guarda", "-e", "ESTADO=/logs/.banidor",
                           "-e", "SAIDA=/repo/testes/lab-guarda/gaveta/nginx/snippets", "-e", "WOSO_BANIDOR_EVENTOS=/logs/guarda.log",
                           "-e", "WOSO_GUARDA_SEGREDOS=/nada", "-e", "WOSO_BANIDOR_LIBERADOS=/logs/.liberados", "-e", "WOSO_BANIDOR_CF=/nada",
                           "-e", "WOSO_BANIDOR_AUDITORIA=/logs/.aud.log", "-e", "WOSO_SENTINELA_ESTADO=/nada", "-e", "WOSO_BANIDOR_CONFIG=/logs/.banidor.json",
                           "woso-banidor-teste", "python3", "-I", "/repo/host/usr/local/lib/woso-guarda/banidor.py"],
                          capture_output=True, text=True, env=AMB)


class SemRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


abrir = urllib.request.build_opener(SemRedir).open


class Sessao:
    def __init__(self, ip):
        self.ip, self.ck = ip, {"wordpress_test_cookie": "WP%20Cookie%20check"}

    def req(self, caminho, dados=None):
        r = urllib.request.Request(U + caminho, data=urllib.parse.urlencode(dados, doseq=True).encode() if dados is not None else None)
        r.add_header("X-Forwarded-For", self.ip)
        r.add_header("X-Forwarded-Proto", "https")
        r.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.ck.items()))
        try:
            resp = abrir(r)
        except urllib.error.HTTPError as e:
            resp = e
        for h in resp.headers.get_all("Set-Cookie") or []:
            n, v = h.split(";", 1)[0].split("=", 1)
            self.ck[n] = v
        return resp.status, resp.headers.get("Location", ""), resp.read().decode("utf-8", "replace")

    def login(self, usuario):
        return self.req(f"/{ENV['LAB_SLUG']}/", {"log": usuario, "pwd": ENV["LAB_ADMIN_SENHA"], "wp-submit": "Entrar", "testcookie": "1"})

    def form(self, aba, op):
        _, _, h = self.req(f"/wp-admin/admin.php?page=woso-guarda&tab={aba}")
        m = re.search(r'name="op" value="' + op + r'">.*?name="_wpnonce" value="([0-9a-f]+)"', h, re.S)
        return m.group(1) if m else None

    def get(self, caminho, ua=None, metodo=None, dados=None):
        r = urllib.request.Request(U + caminho, data=dados, method=metodo)
        r.add_header("X-Forwarded-For", self.ip)
        r.add_header("X-Forwarded-Proto", "https")
        if ua is not None:
            r.add_header("User-Agent", ua)
        try:
            resp = abrir(r)
        except urllib.error.HTTPError as e:
            resp = e
        return resp.status, resp.headers, resp.read().decode("utf-8", "replace")

    def acao(self, aba, op, codigo=None, **campos):
        nonce = self.form(aba, op)
        dados = dict(action="woso_guarda_painel", op=op, aba=aba, _wpnonce=nonce or "x", **campos)
        if codigo is not None:
            dados["codigo"] = codigo
        st, loc, _ = self.req("/wp-admin/admin-post.php", dados)
        m = re.search(r"woso_msg=(\w+)", loc)
        return m.group(1) if m else f"{st}:{loc[:80]}"


# preparação: fila de pedidos (o host cria), 2FA do admin com segredo conhecido, sem estado anterior
dc("sh", "-c", "rm -f /var/log/woso/.banidor/* /var/log/woso/.banidor.json /var/log/woso/.liberados; "
               "install -m 640 -o 33 -g 33 /dev/null /var/log/woso/guarda-pedidos.log")
wpc("eval", 'WOSO_Guarda::gravar_segredo(1, "12345678901234567890"); delete_option("woso_guarda_opcoes"); '
            'require_once ABSPATH."wp-admin/includes/user.php"; foreach (["cadpendente","cadrecusa","cadoutro"] as $l) { $u = get_user_by("login", $l); if ($u) { wp_delete_user($u->ID); } }')
banidor()


def log_php(n=30):
    return dc("tail", "-n", str(n), "/var/log/woso/guarda.log")


def estado():
    return json.loads(dc("cat", "/var/log/woso/guarda-estado.json") or "{}")


def opcao(k):
    return wpc("eval", f'echo json_encode(WOSO_Guarda::opcao("{k}"));').strip()


adm = Sessao("5.5.1.10")
st, _, _ = adm.login("adminlab")
caso("1 admin entra", st == 302, st)
adm.req("/wp-admin/")                                # 1º acesso: o AIOS pode redirecionar para a tela de boas-vindas dele
SECOES = ("geral", "login", "usuarios", "bloqueios", "firewall", "arquivos", "comentarios", "ferramentas", "registros", "config", "aios")
for aba in SECOES:
    st, _, h = adm.req(f"/wp-admin/admin.php?page=woso-guarda&tab={aba}")
    caso(f"2 seção {aba} abre sem erro", st == 200 and 'class="woso-nav"' in h and h.count('page=woso-guarda&#038;tab=') >= 11
         and "Fatal" not in h and "Warning" not in h and "Notice:" not in h, (st, re.findall(r"(?:Fatal|Warning|Notice)[^<]{0,200}", h)[:2]))
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=geral")
caso("3 visão geral: nota de proteção e recomendações", re.search(r'<div><strong>\d{1,3}</strong><span>de 100</span>', h) is not None and "Recomendações" in h)
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=login")
caso("3b travado: formulários desabilitados e barra pedindo o código", "Edição travada" in h and "<fieldset disabled>" in h and "<fieldset>" not in h)
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=aios")
caso("3c equivalência com o AIOS lista os recursos", h.count("<tr>") >= 60 and "recriado" in h and "backlog" in h, h.count("<tr>"))

r = adm.acao("bloqueios", "banir", ip="5.5.2.20", horas="2")
caso("4 travado: pedido recusado", r == "travada", r)
r = adm.acao("bloqueios", "desbloquear", codigo="000000")
caso("5 código errado não libera", r == "codigo", r)
r = adm.acao("bloqueios", "desbloquear", codigo=totp())
caso("6 código certo libera a edição", r == "liberado", r)
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=login")
caso("6b liberado: barra com o prazo e formulários ativos", "Edição liberada" in h and "<fieldset disabled>" not in h and 'data-ate="' in h)

r = adm.acao("bloqueios", "banir", ip="5.5.2.20", horas="2")
caso("7 bloquear IP: pedido enviado", r == "enviado", r)
fila = dc("cat", "/var/log/woso/guarda-pedidos.log")
caso("7b pedido na fila (tipo banir, uid 1)", '"tipo":"banir"' in fila and '"uid":1' in fila, fila[-200:])
r = adm.acao("bloqueios", "liberar", rede="5.5.3.0/24", nota="escritório")
caso("8 liberar: enviado", r == "enviado", r)
r = adm.acao("login", "salvar", **{"s[login_tentativas]": "5", "s[login_janela_min]": "10", "s[login_ban_max_min]": "120",
                                   "o[inexistente_na_hora]": "0", "o[nomes_extras]": "suporte\nTi-Admin\n<script>"})
caso("9 cartão misto (servidor + site): pedido enviado e opções salvas", r == "enviado" and opcao("inexistente_na_hora") == "0"
     and "ti-admin" in opcao("nomes_extras") and "script" not in opcao("nomes_extras"), (r, opcao("nomes_extras")))
caso("9b afrouxar (usuário inexistente) fica na auditoria com afrouxa=1", '"campo":"inexistente_na_hora","de":1,"para":0,"afrouxa":1' in log_php(), log_php(5)[-300:])
r = adm.acao("login", "salvar", **{"o[sessao_horas]": "13"})
caso("10 sessão de 13 h: fora da faixa, nada muda", r == "faixa" and opcao("sessao_horas") == "4", r)
r = adm.acao("bloqueios", "salvar", **{"s[n404_limite]": "1000"})
caso("10b limite do servidor fora da faixa: recusado já no painel", r == "faixa", r)
b = banidor()
est = estado()
caso("11 servidor aplicou banir, liberar e limites", any(p["status"] == "aplicado" and "banir 5.5.2.20" in p["resumo"] for p in est.get("pedidos", []))
     and est.get("config", {}).get("login_tentativas") == 5 and any(l["rede"] == "5.5.3.0/24" for l in est.get("liberados", [])),
     (b.stderr[-300:], est.get("pedidos")))
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=registros")
caso("11b Registros mostra os pedidos aplicados e a auditoria", "banir 5.5.2.20" in h and "aplicado" in h)
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=bloqueios")
caso("11c Bloqueios mostra o IP bloqueado e o liberado", "5.5.2.20" in h and "5.5.3.0/24" in h)
r = adm.acao("bloqueios", "desbanir", ips=["5.5.2.20"])
banidor()
caso("12 desbloquear marcado", not any(x["ip"] == "5.5.2.20" for x in estado()["banidor"]["recentes"]))

# Regras do nginx de verdade (banidor grava os arquivos e recarrega o nginx do lab)
r = adm.acao("firewall", "salvar", **{"s[regras_6g]": "1", "s[post_sem_ua]": "1", "s[ua_bloqueados]": "sqlmap\nNikto"})
b = banidor()
time.sleep(1)
v = Sessao("5.5.30.%d" % (int(time.time()) % 200 + 2))
cod = {
    "consulta normal": v.get("/?s=cadeira+de+escritorio")[0],
    "union select": v.get("/?id=1%20union%20select%201,2")[0],
    "subir pasta": v.get("/?f=../../etc/passwd")[0],
    "script": v.get("/?q=%3Cscript%3Ealert(1)")[0],
    "UA sqlmap": v.get("/", ua="sqlmap/1.7")[0],
    "UA navegador": v.get("/", ua="Mozilla/5.0 (Windows NT 10.0) Chrome/131")[0],
    "POST sem UA": v.get("/", ua="", metodo="POST", dados=b"a=1")[0],
}
caso("13 regras ligadas valem no nginx: maliciosas 403, normais passam",
     r == "enviado" and cod["union select"] == 403 and cod["subir pasta"] == 403 and cod["script"] == 403 and cod["UA sqlmap"] == 403
     and cod["POST sem UA"] == 403 and cod["consulta normal"] == 200 and cod["UA navegador"] == 200, (r, cod, b.stderr[-200:]))
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=firewall")
caso("13b painel mostra as regras ligadas e a lista", 'name="s[regras_6g]" value="1" checked' in h and "Nikto" in h, "")
st, _, h = adm.req("/wp-admin/post-new.php?x=../teste")
caso("13c /wp-admin/ fora das consultas maliciosas", st == 200, st)

# Opções do site com efeito real
r = adm.acao("firewall", "salvar", **{"o[rest_anonimo]": "1", "o[rest_liberados]": "oembed\nwoso-guarda", "o[feeds_off]": "1", "o[copia_off]": "1",
                                      "o[gerador]": "0", "o[manutencao]": "0", "o[manutencao_msg]": ""})
anon = Sessao("5.5.31.%d" % (int(time.time()) % 200 + 2))
st_rest = anon.get("/wp-json/wp/v2/posts")[0]
st_emb = anon.get("/wp-json/oembed/1.0/embed?url=" + urllib.parse.quote(U + "/"))[0]
st_feed, hd_feed, _ = anon.get("/feed/?x=1")
_, _, home = anon.get("/?semcache=1")
caso("14 REST só para logados (oEmbed liberado), feed vai para a home, cópia barrada, versão visível",
     r == "salvo" and st_rest == 401 and st_emb != 401 and st_feed == 301 and "contextmenu" in home and 'name="generator"' in home,
     (r, st_rest, st_emb, st_feed, "contextmenu" in home, 'name="generator"' in home))
st, _, h = adm.req("/wp-json/wp/v2/posts")
caso("14b logado continua usando a REST", st == 200, st)
r = adm.acao("firewall", "salvar", **{"o[manutencao]": "1", "o[manutencao_msg]": "Volto já"})
st_m, hd_m, h_m = anon.get("/?manut=1")
st_r = anon.get("/robots.txt")[0]
st_a, _, _ = adm.req("/?manut=2")
caso("15 manutenção: visitante 503 com Retry-After e mensagem; robots.txt e admin passam",
     st_m == 503 and hd_m.get("Retry-After") == "3600" and "Volto já" in h_m and st_r == 200 and st_a == 200, (st_m, st_r, st_a))
adm.acao("firewall", "salvar", **{"o[manutencao]": "0", "o[rest_anonimo]": "0", "o[feeds_off]": "0", "o[copia_off]": "0", "o[gerador]": "1"})
caso("15b desligar volta ao normal", anon.get("/wp-json/wp/v2/posts")[0] == 200 and anon.get("/?manut=3")[0] == 200)

r = adm.acao("usuarios", "salvar", **{"o[senha_min]": "12", "o[app_senhas_off]": "1", "o[aprovacao_manual]": "1"})
_, _, perf = adm.req("/wp-admin/profile.php")
nonce = re.search(r'name="_wpnonce" value="([0-9a-f]+)"', perf).group(1)
st, loc, h = adm.req("/wp-admin/profile.php", {"_wpnonce": nonce, "action": "update", "user_id": "1", "from": "profile", "checkuser_id": "1",
                                               "email": "lab@example.test", "nickname": "adminlab", "display_name": "adminlab", "pass1": "curta123", "pass2": "curta123"})
caso("16 senha mínima: senha curta recusada no perfil", r == "salvo" and st == 200 and "pelo menos 12" in h, (r, st, loc))
wpc("eval", 'wp_set_current_user(0); register_new_user("cadpendente", "cadpendente@example.test"); register_new_user("cadrecusa", "cadrecusa@example.test");')
st, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=usuarios")
caso("17 cadastro do visitante fica pendente e aparece no painel", "cadpendente" in h and "Cadastros esperando aprovação" in h)
uid_p = wpc("eval", 'echo get_user_by("login","cadpendente")->ID;').strip()
uid_r = wpc("eval", 'echo get_user_by("login","cadrecusa")->ID;').strip()
r1 = adm.acao("usuarios", "aprovar", uid=uid_p)
r2 = adm.acao("usuarios", "recusar", uid=uid_r)
caso("17b aprovar tira a pendência; recusar apaga", r1 == "salvo" and r2 == "salvo" and wpc("eval", f'echo get_user_meta({uid_p}, "woso_guarda_pendente", true) ? "p" : "ok";').strip() == "ok"
     and wpc("eval", 'echo get_user_by("login","cadrecusa") ? "existe" : "apagado";').strip() == "apagado", (r1, r2))
wpc("eval", 'wp_set_current_user(0); register_new_user("cadoutro", "cadoutro@example.test");')
r = adm.acao("usuarios", "recusar", uid="1")                 # nonce válido (há um pendente), alvo errado
caso("17c recusar admin (sem pendência): recusado", r == "erro" and wpc("eval", 'echo get_userdata(1) ? "ok" : "x";').strip() == "ok", r)
wpc("eval", 'do_action("wp_login_failed", "naoexiste", new WP_Error("invalid_username"));')
caso("18 usuário inexistente com a opção desligada: não bloqueia na hora", '"motivo":"inexistente"' in log_php(3), log_php(3))

r = adm.acao("comentarios", "salvar", **{"o[spam_limite]": "2", "o[spam_lixeira_dias]": "30", "o[isca_comentarios]": "1", "o[ts_comentarios]": "0"})
wpc("eval", 'foreach ([1,2] as $i) { $id = wp_insert_comment(["comment_post_ID"=>1,"comment_content"=>"spam $i","comment_author_IP"=>"5.5.40.1","comment_approved"=>1]); wp_spam_comment($id); }')
caso("19 IP com 2 comentários de spam: evento para o servidor", '"ev":"spam_limite"' in log_php(5) and "5.5.40.1" in log_php(5), log_php(5)[-300:])
banidor()
caso("19b servidor bloqueia o IP de quem comentou", any(x["ip"] == "5.5.40.1" and x["tipo"] == "spam" for x in estado()["banidor"]["recentes"]))
caso("19c lixeira de spam agendada", wpc("eval", 'echo wp_next_scheduled("woso_guarda_spam_lixeira") ? "sim" : "nao";').strip() == "sim")

# Sessões: encerrar as outras sessões do próprio admin
outra = Sessao("5.5.1.13")
outra.login("adminlab")
st1 = outra.req("/wp-admin/")[0]
r = adm.acao("usuarios", "encerrar_sessoes", uid="1")
st2, loc2, _ = outra.req("/wp-admin/")
st3 = adm.req("/wp-admin/")[0]
caso("20 encerrar as outras sessões: a outra cai, a atual segue", st1 == 200 and r == "salvo" and st2 in (302, 403, 404) and st3 == 200, (st1, r, st2, st3))

# Exportar, importar e padrões
_, _, h = adm.req("/wp-admin/admin.php?page=woso-guarda&tab=ferramentas")
link = re.search(r'href="([^"]*action=woso_guarda_exportar[^"]*)"', h).group(1).replace("&#038;", "&").replace("&amp;", "&")
st, _, js = adm.req(re.sub(r"^https?://[^/]+", "", link))
cfg = json.loads(js) if st == 200 else {}
caso("21 exportar: JSON com opções do site e do servidor, sem segredo", cfg.get("formato") == "woso-guarda-config" and cfg["site"]["senha_min"] == 12
     and cfg["servidor"].get("regras_6g") is True and "chave" not in js and ENV["LAB_SLUG"] not in js, js[:200])
cfg["site"]["sessao_horas"] = 5
r = adm.acao("ferramentas", "importar", json=json.dumps(cfg))
caso("21b importar aplica", r == "importado" and opcao("sessao_horas") == "5", r)
r = adm.acao("ferramentas", "importar", json='{"formato":"outro"}')
r2 = adm.acao("ferramentas", "importar", json=json.dumps({"formato": "woso-guarda-config", "site": {"sessao_horas": 99}}))
caso("21c importar lixo ou valor fora da faixa: recusado", r == "json" and r2 == "faixa" and opcao("sessao_horas") == "5", (r, r2))
r = adm.acao("ferramentas", "padroes")
banidor()
est = estado()
caso("22 restaurar padrões: site e servidor voltam ao padrão", r == "enviado" and opcao("sessao_horas") == "4" and opcao("senha_min") == "0"
     and est["config"]["regras_6g"] is False and est["config"]["ua_bloqueados"] == [] and est["config"]["login_tentativas"] == 3, (r, est.get("config")))
caso("22b regras desligadas valem no nginx", Sessao("5.5.32.9").get("/?id=1%20union%20select%201")[0] == 200)

# Permissões, freio e fila
aut = Sessao("5.5.1.11")
aut.login("autor")
st, _, h = aut.req("/wp-admin/admin.php?page=woso-guarda")
caso("23 autor não abre o painel", st == 403 or "não tem permissão" in h or "not allowed" in h, st)
st, loc, _ = aut.req("/wp-admin/admin-post.php", {"action": "woso_guarda_painel", "op": "banir", "ip": "1.2.3.4", "_wpnonce": "x"})
caso("23b autor não consegue mandar pedido", "woso_msg=enviado" not in loc, (st, loc))
dc("sh", "-c", "chmod 444 /var/log/woso/guarda-pedidos.log")
r = adm.acao("config", "girar_sal")
caso("24 fila indisponível: erro claro", r == "erro", r)
dc("sh", "-c", "chmod 640 /var/log/woso/guarda-pedidos.log; chown 33:33 /var/log/woso/guarda-pedidos.log")
r = adm.acao("config", "travar")
r2 = adm.acao("bloqueios", "banir", ip="5.5.2.22", horas="1")
caso("25 travar agora: próxima alteração recusada", r == "travado" and r2 == "travada", (r, r2))
ad2 = Sessao("5.5.1.12")
ad2.login("adminlab")
res = [ad2.acao("bloqueios", "desbloquear", codigo="111111") for _ in range(6)]
caso("26 cinco códigos errados: edição bloqueada por 15 min", res[-1] == "freio", res)
r = ad2.acao("bloqueios", "desbloquear", codigo=totp(int(time.time() // 30) + 1))
caso("26b bloqueada mesmo com código certo", r == "freio", r)
wpc("eval", 'global $wpdb; $wpdb->query("DELETE FROM {$wpdb->options} WHERE option_name LIKE \'%woso_guarda_painel_freio%\'");')
wpc("eval", 'foreach (get_users(["meta_key"=>"woso_guarda_pendente"]) as $u) { require_once ABSPATH."wp-admin/includes/user.php"; wp_delete_user($u->ID); }')
wpc("eval", 'delete_option("woso_guarda_opcoes"); wp_clear_scheduled_hook("woso_guarda_spam_lixeira"); global $wpdb; $wpdb->query("DELETE FROM {$wpdb->comments} WHERE comment_author_IP=\'5.5.40.1\'");')
print("RESULTADO:", "todos os casos passaram" if falhas == 0 else f"{falhas} caso(s) falharam")
sys.exit(1 if falhas else 0)
