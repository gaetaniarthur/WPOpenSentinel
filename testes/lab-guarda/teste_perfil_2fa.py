#!/usr/bin/env python3
"""Teste da configuração do 2FA pelo perfil (WP OpenSentinel) no laboratório, com o AIOS desligado: o usuário "autor"
entra, configura o 2FA (chave mostrada uma vez), confirma com o código do app, recebe os códigos de emergência,
entra de novo com o código, e desliga. Também confere que outro usuário não consegue mexer no 2FA dele.
Uso: python testes/lab-guarda/teste_perfil_2fa.py (subir.sh antes)."""
import base64
import hashlib
import hmac
import html
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AQUI = os.path.dirname(os.path.abspath(__file__))
ENV = dict(l.strip().split("=", 1) for l in open(os.path.join(AQUI, ".env")) if "=" in l)
U = "http://localhost:8088"
falhas = 0


def caso(nome, cond, det=""):
    global falhas
    print(("OK      " if cond else "FALHOU  ") + nome + ("" if cond else f"  ({str(det)[:300]})"))
    falhas += 0 if cond else 1


def wpc(*args):
    return subprocess.run(["docker", "compose", "exec", "-T", "-u", "www-data", "wordpress", "php", "-d",
                           "disable_functions=", "/usr/local/bin/wp", *args], cwd=AQUI, capture_output=True, text=True,
                          env=dict(os.environ, MSYS_NO_PATHCONV="1")).stdout


class SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


abrir = urllib.request.build_opener(SemRedirecionar).open


class Sessao:
    def __init__(self, ip):
        self.ip, self.ck = ip, {"wordpress_test_cookie": "WP%20Cookie%20check", "woso_portao": ENV["LAB_PORTAO"]}

    def req(self, caminho, dados=None):
        r = urllib.request.Request(U + caminho, data=urllib.parse.urlencode(dados).encode() if dados else None)
        r.add_header("X-Forwarded-For", self.ip)
        r.add_header("X-Forwarded-Proto", "https")
        r.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.ck.items()))
        try:
            resp = abrir(r)
        except urllib.error.HTTPError as e:
            resp = e
        for h in resp.headers.get_all("Set-Cookie") or []:
            nome, valor = h.split(";", 1)[0].split("=", 1)
            if "deleted" in valor or "expires=Thu, 01-Jan-1970" in h:
                self.ck.pop(nome, None)
            else:
                self.ck[nome] = valor
        return resp.status, resp.headers.get("Location", ""), resp.read().decode("utf-8", "replace")

    def login(self, usuario, senha, codigo=""):
        return self.req("/wp-login.php", {"log": usuario, "pwd": senha, "wp-submit": "Entrar", "testcookie": "1",
                                           "cf-turnstile-response": "XXXX.DUMMY.TOKEN.XXXX", "woso_codigo_2fa": codigo})

    def form(self, pagina, acao):
        _, _, h = self.req(pagina)
        m = re.search(r'name="acao" value="' + acao + r'"><input type="hidden" name="uid" value="(\d+)">'
                      r'<input type="hidden" id="_wpnonce" name="_wpnonce" value="([0-9a-f]+)"', h)
        return (m.group(1), m.group(2), h) if m else (None, None, h)


def totp(b32, passo):
    chave = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    h = hmac.new(chave, struct.pack(">Q", passo), hashlib.sha1).digest()
    o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


SENHA = ENV["LAB_ADMIN_SENHA"]
PAG_AUTOR = "/wp-admin/profile.php?page=woso-guarda-2fa"            # autor não lista usuários: fica em Perfil
PAG_ADMIN_AUTOR = "/wp-admin/users.php?page=woso-guarda-2fa&user_id=2"
wpc("plugin", "deactivate", "all-in-one-wp-security-and-firewall")
wpc("eval", 'foreach (array("woso_guarda_totp","woso_guarda_totp_pendente","woso_guarda_totp_passo","woso_guarda_emergencia") as $m) { delete_user_meta(2,$m); delete_user_meta(1,$m); } foreach (array(1,2) as $u) { delete_transient("woso_guarda_2fa_freio_$u"); delete_transient("woso_guarda_sem2fa_$u"); }')
try:
    s = Sessao("5.5.6.10")
    st, loc, _ = s.login("autor", SENHA)
    caso("1 autor (sem 2FA) entra", st == 302, (st, loc))
    _, _, hp = s.req("/wp-admin/profile.php")
    caso("2a perfil (formulário do WordPress) sem formulário do 2FA dentro, só o link", "woso_guarda_2fa" not in hp
         and "Gerenciar a verificação em duas etapas" in hp)
    uid, nonce, h = s.form(PAG_AUTOR, "iniciar")
    caso("2 página do 2FA mostra o botão de gerar a chave", bool(nonce), h[-300:])
    st, _, _ = s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "iniciar", "uid": uid, "_wpnonce": nonce})
    _, _, h = s.req(PAG_AUTOR)
    m = re.search(r'letter-spacing:3px[^>]*>([A-Z2-7 ]+)</code>', h)
    b32 = m.group(1).replace(" ", "") if m else ""
    caso("3 chave aparece uma vez no perfil", len(b32) == 32, h[-500:])
    _, _, h2 = s.req(PAG_AUTOR)
    caso("3b recarregar o perfil não mostra a chave de novo", b32 not in h2.replace(" ", "") if b32 else False)
    pend = wpc("user", "meta", "get", "2", "woso_guarda_totp_pendente").strip()
    caso("3c chave pendente guardada cifrada no banco", pend.startswith("v1:") and b32 not in pend, pend[:10])
    trans = wpc("eval", 'global $wpdb; echo (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->options} WHERE option_value LIKE \'%' + b32[:12] + '%\'");').strip()
    caso("3d chave não fica em texto puro em nenhuma opção/transient", trans == "0", trans)
    uid, nonce, _ = s.form(PAG_AUTOR, "confirmar")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "confirmar", "uid": uid, "_wpnonce": nonce, "codigo": "000000"})
    caso("4 confirmar com código errado não ativa", wpc("user", "meta", "get", "2", "woso_guarda_totp").strip() == "")
    uid, nonce, _ = s.form(PAG_AUTOR, "confirmar")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "confirmar", "uid": uid, "_wpnonce": nonce,
                                       "codigo": totp(b32, int(time.time() // 30))})
    _, _, h = s.req(PAG_AUTOR)
    codigos = re.findall(r"\b[A-HJ-NP-Z2-9]{10}\b", html.unescape(h.split("Códigos de emergência", 1)[-1])[:400])
    caso("5 código certo ativa e mostra 8 códigos de emergência", len(codigos) == 8 and "ativo" in h.lower(), codigos)

    # Recadastrar (trocar a chave): exige o código atual; depois, a chave velha não vale mais.
    uid, nonce, _ = s.form(PAG_AUTOR, "iniciar")
    caso("5b com 2FA ativo, aparece 'Trocar a chave'", bool(nonce))
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "iniciar", "uid": uid, "_wpnonce": nonce, "codigo": "000000"})
    caso("5c trocar a chave sem o código atual: recusado", wpc("user", "meta", "get", "2", "woso_guarda_totp_pendente").strip() == "")
    time.sleep(31)
    uid, nonce, _ = s.form(PAG_AUTOR, "iniciar")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "iniciar", "uid": uid, "_wpnonce": nonce,
                                       "codigo": totp(b32, int(time.time() // 30))})
    _, _, h = s.req(PAG_AUTOR)
    m = re.search(r'letter-spacing:3px[^>]*>([A-Z2-7 ]+)</code>', h)
    b32_novo = m.group(1).replace(" ", "") if m else ""
    uid, nonce, _ = s.form(PAG_AUTOR, "confirmar")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "confirmar", "uid": uid, "_wpnonce": nonce,
                                       "codigo": totp(b32_novo, int(time.time() // 30))})
    _, _, h = s.req(PAG_AUTOR)
    codigos_novos = re.findall(r"\b[A-HJ-NP-Z2-9]{10}\b", html.unescape(h.split("Códigos de emergência", 1)[-1])[:400])
    caso("5d com o código atual: chave nova ativa e códigos de emergência novos", len(b32_novo) == 32 and b32_novo != b32
         and len(codigos_novos) == 8 and not set(codigos_novos) & set(codigos), (len(b32_novo), len(codigos_novos)))
    s9 = Sessao("5.5.6.19")
    st, _, _ = s9.login("autor", SENHA, totp(b32, int(time.time() // 30)))
    caso("5e código da chave VELHA não entra mais", st == 200)
    st, _, _ = s9.login("autor", SENHA, codigos[1] if len(codigos) > 1 else "x")
    caso("5f código de emergência VELHO não entra mais", st == 200)
    b32, codigos = b32_novo, codigos_novos

    s2 = Sessao("5.5.6.11")
    st, loc, _ = s2.login("autor", SENHA)
    caso("6 depois de ativado, senha sem código não entra: vai para a tela do código, sem sessão",
         st == 302 and "action=woso_2fa" in loc and not any(k.startswith("wordpress_logged_in") for k in s2.ck), (st, loc))
    time.sleep(1)
    st, _, _ = s2.login("autor", SENHA, totp(b32, int(time.time() // 30) + 1))
    caso("7 entra com o código do app (passo seguinte, relógio adiantado)", st == 302)
    st, _, _ = s2.login("autor", SENHA, codigos[0] if codigos else "x")
    caso("8 entra com código de emergência", st == 302)

    s3 = Sessao("5.5.6.12")
    st, _, _ = s3.login("adminlab", SENHA, "")
    caso("9 admin sem 2FA (AIOS desligado) não entra", st == 200)
    wpc("woso-guarda", "permitir_sem_2fa", "1")
    st, _, _ = s3.login("adminlab", SENHA, "")
    caso("9b liberado pelo servidor (30 min), o admin entra", st == 302)
    _, nonce_outro, _ = s3.form(PAG_ADMIN_AUTOR, "desligar_outro")
    caso("10 admin vê 'Desligar o 2FA deste usuário' no perfil do autor", bool(nonce_outro))
    _, nonce_proprio, _ = s3.form(PAG_ADMIN_AUTOR, "iniciar")
    caso("10b admin NÃO pode configurar o 2FA de outro", not nonce_proprio)
    st, _, _ = s3.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "desligar_outro", "uid": "2", "_wpnonce": "0bad"})
    caso("11 nonce falso é recusado", st in (403, 200) and wpc("user", "meta", "get", "2", "woso_guarda_totp").strip() != "")

    uid, nonce, _ = s.form(PAG_AUTOR, "desligar")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "desligar", "uid": uid, "_wpnonce": nonce, "codigo": "123456"})
    caso("12 desligar exige código válido", wpc("user", "meta", "get", "2", "woso_guarda_totp").strip() != "")
    s.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "desligar_outro", "uid": "2", "_wpnonce": nonce})
    caso("12b autor não usa o nonce de 'desligar' para 'desligar_outro'", wpc("user", "meta", "get", "2", "woso_guarda_totp").strip() != "")
    s3.req("/wp-admin/admin-post.php", {"action": "woso_guarda_2fa", "acao": "desligar_outro", "uid": "2", "_wpnonce": nonce_outro})
    caso("13 admin desliga o 2FA do autor", wpc("user", "meta", "get", "2", "woso_guarda_totp").strip() == "")
finally:
    wpc("transient", "delete", "woso_guarda_sem2fa_1")
    wpc("plugin", "activate", "all-in-one-wp-security-and-firewall")
print("RESULTADO:", "todos os casos passaram" if falhas == 0 else f"{falhas} caso(s) falharam")
sys.exit(1 if falhas else 0)
