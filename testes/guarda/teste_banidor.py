#!/usr/bin/env python3
"""Testes do banidor (WO OpenSentinel, fase 2), num container descartável (testes/guarda/rodar.sh), com log falso do
nginx no formato do "docker logs --timestamps", sem nginx e sem DNS (respostas falsas)."""
import json
import os
import subprocess
import sys
import tempfile
import time

PY = "/repo/host/usr/local/lib/woso-guarda/banidor.py"
T = tempfile.mkdtemp(prefix="banidor-")
LOG, ESTADO, SAIDA = f"{T}/nginx.log", f"{T}/estado", f"{T}/snippets"
os.makedirs(SAIDA)
with open(f"{T}/liberados", "w") as f:
    f.write("# teste\n5.5.9.200\n2a0b:aa::/48\n")
with open(f"{T}/segredos", "w") as f:
    f.write("SLUG=acesso-teste-123456\nPORTAO=" + "a" * 64 + "\n")
with open(f"{T}/cf4", "w") as f:
    f.write("173.245.48.0/20\n")
with open(f"{T}/cf6", "w") as f:
    f.write("2606:4700::/32\n")
BIN = f"{T}/bin"
os.makedirs(BIN)
with open(f"{BIN}/woso-enviar-alerta", "w") as f:
    f.write(f'#!/bin/sh\n{{ echo "=== $*"; cat; }} >> {T}/emails\n')
os.chmod(f"{BIN}/woso-enviar-alerta", 0o755)
falhas = 0
relogio = [int(time.time()) - 60]
# Faixas "oficiais" de teste (o banidor baixa por file:// aqui).
with open(f"{T}/fx-google.json", "w") as f:
    json.dump({"prefixes": [{"ipv4Prefix": "34.100.182.96/28"}, {"ipv4Prefix": "192.178.5.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}, f)
with open(f"{T}/fx-bing.json", "w") as f:
    json.dump({"prefixes": [{"ipv4Prefix": "157.55.39.0/24"}]}, f)


def linha(ip, met, uri, st, ua="Mozilla/5.0", passo=1):
    relogio[0] += passo
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(relogio[0])) + ".123456789Z"
    return f'{ts} {ip} - - [x] "{met} {uri} HTTP/1.1" {st} 10 "-" "{ua}" "{ip}, 172.18.0.1"\n'


def rodar(linhas, *args, dns=None):
    with open(LOG, "a") as f:
        f.writelines(linhas)
    env = dict(os.environ, WOSO_BANIDOR_LOG=LOG, ESTADO=ESTADO, SAIDA=SAIDA, WOSO_BANIDOR_SEM_NGINX="1",
               WOSO_BANIDOR_LIBERADOS=f"{T}/liberados", WOSO_GUARDA_SEGREDOS=f"{T}/segredos",
               WOSO_BANIDOR_CF=f"{T}/cf4:{T}/cf6", WOSO_BANIDOR_DNS=json.dumps(dns or {}),
               WOSO_BANIDOR_EVENTOS=f"{T}/guarda.log", WOSO_BANIDOR_AUDITORIA=f"{T}/aud/eventos.log",
               WOSO_BANIDOR_ROTACAO_PHP="2000", WOSO_BANIDOR_CONFIG=f"{T}/banidor.json",
               WOSO_BANIDOR_ROBOS_ARQ=f"{T}/robos.json", WOSO_BANIDOR_ROBOS_MIN_GOOGLE="2", WOSO_BANIDOR_ROBOS_MIN_BING="1",
               WOSO_BANIDOR_ROBOS_URLS=f"google=file://{T}/fx-google.json bing=file://{T}/fx-bing.json",
               PATH=f"{BIN}:{os.environ['PATH']}", PROJETO="teste")
    return subprocess.run([sys.executable, "-I", PY, *args], env=env, capture_output=True, text=True, timeout=60)


def geo():
    try:
        return open(f"{SAIDA}/woso-banidos.geo").read()
    except FileNotFoundError:
        return ""


def bans():
    return json.load(open(f"{ESTADO}/estado.json"))["bans"]


def caso(nome, cond, det=""):
    global falhas
    print(("OK      " if cond else "FALHOU  ") + nome + ("" if cond else f"\n        {str(det)[:800]}"))
    falhas += 0 if cond else 1


A = "5.5.5.10"
r = rodar([linha(A, "POST", "/wp-login.php", "200"), linha(A, "POST", "/acesso-teste-123456/", "200")])
caso("1 duas falhas de login: sem ban", r.returncode == 0 and A not in geo(), r.stderr)
r = rodar([linha(A, "POST", "/acesso-teste-123456", "200")])
b = bans().get(A, {})
caso("2 terceira falha em 10 min: ban de 10 min no geo", f"{A} 1;" in geo() and b.get("tipo") == "login" and
     595 <= b["ate"] - b["desde"] <= 605, (r.stderr, b))

r = rodar([linha(A, "POST", "/wp-login.php", "200")] * 1)
caso("3 linha já lida não conta de novo (releitura do mesmo log)", r.returncode == 0)
r = rodar([])
caso("3b rodada sem linhas novas não muda nada", r.returncode == 0 and f"{A} 1;" in geo(), r.stderr)

def ev_cedo(**k):
    return json.dumps(dict({"t": relogio[0]}, **k)) + chr(10)


B = "5.5.5.11"
rodar([linha(B, "POST", "/wp-login.php", "200"), linha(B, "POST", "/wp-login.php", "200")])
relogio[0] += 1
with open(f"{T}/guarda.log", "a") as f:
    f.write(ev_cedo(ev="login_ok", ip=B, uid=2, papel="editor"))
relogio[0] += 1
r = rodar([linha(B, "POST", "/wp-login.php", "200")])
caso("4 login certo (evento do PHP) zera as falhas", B not in geo(), r.stderr)
B2 = "5.5.5.31"
r = rodar([linha(B2, "POST", "/wp-login.php", "200"), linha(B2, "POST", "/wp-login.php", "200"),
           linha(B2, "POST", "/acesso-teste-123456/", "302"), linha(B2, "POST", "/wp-login.php", "200")])
caso("4b um 302 do nginx (bloqueio do AIOS, modo guarda) NÃO vale como login certo: 3 falhas banem", B2 in geo(), r.stderr)

C = "5.5.5.12"
r = rodar([linha(C, "GET", f"/wp-content/uploads/x{i}.jpg", "404") for i in range(40)] +
          [linha(C, "GET", f"/css/a{i}.css?ver=1", "404") for i in range(10)])
caso("5 40 imagens e 10 css quebrados (visitante normal): sem ban", C not in geo(), r.stderr)
D = "5.5.5.13"
r = rodar([linha(D, "GET", f"/site/x{i}.php", "404") for i in range(19)])
caso("6 19 varreduras: sem ban", D not in geo(), r.stderr)
r = rodar([linha(D, "GET", "/.env", "403")])
b = bans().get(D, {})
caso("6b vigésima (403 conta junto): ban de 10 min", f"{D} 1;" in geo() and b.get("tipo") == "404", (r.stderr, b))

G1, G2 = "66.249.66.1", "66.249.66.2"
gua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
r = rodar([linha(G1, "GET", f"/site/{i}", "404", gua) for i in range(25)] +
          [linha(G2, "GET", f"/site/{i}", "404", gua) for i in range(25)],
          dns={G1: "crawl-66-249-66-1.googlebot.com", G2: "falso.exemplo.com"})
caso("7 Googlebot verificado por DNS não é banido", G1 not in geo(), r.stderr)
caso("7b falso Googlebot (DNS não confere) é banido", G2 in geo(), r.stderr)

ips = {"5.5.9.200": "liberado", "10.0.0.5": "privado", "172.18.0.9": "privado docker",
       "173.245.48.10": "Cloudflare", "2606:4700::1": "Cloudflare v6", "2a0b:aa::5": "liberado v6"}
r = rodar([linha(ip, "GET", f"/x{i}.php", "404") for ip in ips for i in range(25)] +
          [linha(ip, "POST", "/wp-login.php", "200") for ip in ips for _ in range(4)])
caso("8 liberados, redes privadas e Cloudflare nunca são banidos", not any(ip in geo() for ip in ips),
     (geo(), r.stderr))

E = "5.5.5.14"
with open(f"{T}/guarda.log", "a") as f:
    f.write(ev_cedo(ev="login_ok", ip=E, uid=2, papel="editor"))
r = rodar([linha(E, "GET", f"/x{i}.php", "404") for i in range(30)])
caso("9 IP com login certo nas últimas 24 h: 404 não bane", E not in geo(), r.stderr)
E2 = "5.5.5.32"
r = rodar([linha(E2, "POST", "/acesso-teste-123456/", "302")] + [linha(E2, "GET", f"/x{i}.php", "404") for i in range(30)])
caso("9b POST com 302 no endereço secreto não dá imunidade: varredura bane", E2 in geo(), r.stderr)
W = "5.5.5.33"
r = rodar([linha(W, "GET", "/.well-known/traffic-advice", "404") for _ in range(40)])
caso("9c consultas a /.well-known/ não contam como varredura", W not in geo(), r.stderr)
A1, A2 = "66.249.70.1", "66.249.70.2"
r = rodar([linha(A1, "GET", f"/s/{i}", "404", "AdsBot-Google (+http://www.google.com/adsbot.html)") for i in range(25)] +
          [linha(A2, "GET", f"/s/{i}", "404", "Mozilla/5.0 (compatible; GoogleOther)") for i in range(25)],
          dns={A1: "rate-limited-proxy-66-249-70-1.google.com", A2: "nao-e-google.example.com"})
caso("9d AdsBot-Google verificado por DNS não é banido; falso GoogleOther é", A1 not in geo() and A2 in geo(), r.stderr)

V6 = "2a0b:1::77"
r = rodar([linha(V6, "GET", f"/x{i}.php", "404") for i in range(20)])
caso("10 IPv6 banido", f"{V6} 1;" in geo(), r.stderr)

with open(LOG, "a") as f:
    f.write('lixo "quebrado\n2026-01-01T00:00:00Z ; rm -rf / - - [x] "GET / HTTP/1.1" 404 1 "-" "x"\n')
r = rodar([])
caso("11 linha malformada ou IP inválido é ignorada", r.returncode == 0 and "rm -rf" not in geo(), r.stderr)

r = rodar([], "--banir", "10.1.2.3", "teste")
caso("12 --banir recusa rede privada", r.returncode == 2 and "10.1.2.3" not in geo(), r.stderr)
r = rodar([], "--banir", "5.5.5.99", "60", "teste manual")
caso("12b --banir manual por 60 min", "5.5.5.99 1;" in geo() and bans()["5.5.5.99"]["tipo"] == "manual", r.stderr)
r = rodar([], "--desbanir", A)
caso("12c --desbanir tira do geo e zera o histórico", A not in geo(), r.stderr)

# Reincidência no login: ban dobra (10 -> 20 min)
F = "5.5.5.15"
r = rodar([linha(F, "POST", "/wp-login.php", "200") for _ in range(3)])
st = json.load(open(f"{ESTADO}/estado.json"))
st["bans"][F]["ate"] = relogio[0] - 1          # simula o fim do primeiro ban
json.dump(st, open(f"{ESTADO}/estado.json", "w"))
r = rodar([linha(F, "POST", "/wp-login.php", "200", passo=1) for _ in range(3)])
b = bans().get(F, {})
caso("13 reincidência no login em 24 h: 20 min", 1195 <= b.get("ate", 0) - b.get("desde", 0) <= 1205, (r.stderr, b))

# 5 bans de 404 em 7 dias: 30 dias
H = "5.5.5.16"
for k in range(5):
    r = rodar([linha(H, "GET", f"/p{k}-{i}.php", "404") for i in range(20)])
    st = json.load(open(f"{ESTADO}/estado.json"))
    if k < 4:
        st["bans"][H]["ate"] = relogio[0] - 1
        json.dump(st, open(f"{ESTADO}/estado.json", "w"))
b = bans().get(H, {})
caso("14 quinto ban de 404 em 7 dias: 30 dias", b.get("ate", 0) - b.get("desde", 0) >= 30 * 86400 - 5, b)

# Freio: 301 IPs novos numa rodada
relogio[0] += 1
massa = [linha(f"5.6.{i // 250}.{i % 250 + 1}", "GET", f"/z{j}.php", "404", passo=0) for i in range(301) for j in range(20)]
antes = geo()
r = rodar(massa)
caso("15 freio: 301 bans numa rodada, nada aplicado e CRITICO", r.returncode == 1 and geo() == antes and
     "CRITICO banidor" in open(f"{T}/emails").read(), r.stderr[-300:])

r = rodar([], "--estado")
caso("16 --estado em JSON", r.returncode == 0 and "banidos" in json.loads(r.stdout), r.stdout)
r = rodar([], "--seco")
caso("17 --seco roda sem aplicar", r.returncode == 0, r.stderr)
caso("18 geo só com IPs válidos e cabeçalho", all(l.startswith("#") or l.endswith(" 1;") for l in geo().splitlines()), geo())

# Eventos do PHP (guarda.log): ban imediato, validação, linha incompleta, auditoria no host, rotação.
NL = "\n"


def ev(**k):
    return json.dumps(dict({"t": int(time.time())}, **k)) + NL


with open(f"{T}/guarda.log", "a") as f:
    f.write(ev(ev="login_falha", ip="5.5.4.1", motivo="usuario_inexistente", u="abc"))
    f.write(ev(ev="login_falha", ip="5.5.4.2", motivo="senha"))
    f.write(ev(ev="login_falha", ip="10.0.0.9", motivo="isca"))
    f.write(ev(ev="hack", ip="5.5.4.3", motivo="isca"))
    f.write('{"t": "x", "ev": "login_falha", "ip": "5.5.4.4", "motivo": "isca"}' + NL)
    f.write(ev(ev="login_falha", ip="1.2.3.4; rm", motivo="isca"))
    f.write("nao json" + NL + "x" * 3000 + NL)
    f.write(ev(ev="login_ok", ip="5.5.4.5", uid=1))
    f.write('{"t": 1, "ev": "login_falha", "ip": "5.5.4.6", "motivo": "isca"')      # sem fim de linha
r = rodar([])
caso("19 evento PHP usuário inexistente: ban na hora", "5.5.4.1 1;" in geo(), r.stderr)
caso("19b senha errada (1 vez) não bane; rede privada não bane", "5.5.4.2" not in geo() and "10.0.0.9" not in geo())
caso("19c evento desconhecido, t inválido, IP inválido e lixo ignorados",
     not any(x in geo() for x in ("5.5.4.3", "5.5.4.4", "1.2.3.4")), geo())
caso("19d linha incompleta fica para a próxima rodada", "5.5.4.6" not in geo())
aud = open(f"{T}/aud/eventos.log").read()
caso("19e auditoria copiada para o host (só linhas válidas)", sum(1 for l in aud.splitlines() if "5.5.4." in l or "10.0.0.9" in l) == 4 and "hack" not in aud, aud)
with open(f"{T}/guarda.log", "a") as f:
    f.write("}" + NL)
    for i in range(40):
        f.write(ev(ev="logout", ip="5.5.4.7", uid=1))
r = rodar([])
caso("19f linha completada é lida (isca: ban)", "5.5.4.6 1;" in geo(), r.stderr)
caso("19g guarda.log grande: renomeado e recriado vazio (dono www-data)",
     os.path.getsize(f"{T}/guarda.log") == 0 and os.stat(f"{T}/guarda.log").st_uid == 33,
     os.path.getsize(f"{T}/guarda.log"))
with open(f"{T}/guarda.log", "a") as f:
    f.write(ev(ev="login_falha", ip="5.5.4.8", motivo="nome_proibido"))
r = rodar([])
caso("19h depois da rotação, segue lendo o arquivo novo", "5.5.4.8 1;" in geo(), r.stderr)

pe = f"{T}/guarda-estado.json"
caso("20 estado do painel gravado (root 644) com banidos e eventos",
     os.path.exists(pe) and (os.stat(pe).st_mode & 0o777) == 0o644 and json.load(open(pe))["banidor"]["ativos"] > 0
     and len(json.load(open(pe))["eventos"]) > 0, open(pe).read()[:300] if os.path.exists(pe) else "ausente")

# Pedidos do painel (guarda-pedidos.log): validados e aplicados pelo host, com limites fixos e e-mail.
n_ped = [0]


def pedido(tipo, **dados):
    n_ped[0] += 1
    return json.dumps({"id": "%016x" % (0xabc000 + n_ped[0]), "t": int(time.time()), "tipo": tipo, "dados": dados,
                       "uid": 1, "ip": "5.5.9.9"}) + NL


def pedir(*linhas):
    open(f"{T}/emails", "a").close()
    antes = open(f"{T}/emails").read()
    with open(f"{T}/guarda-pedidos.log", "a") as f:
        f.writelines(linhas)
    r = rodar([])
    return r, open(f"{T}/emails").read()[len(antes):]


def cfg():
    return json.load(open(f"{T}/banidor.json"))


def res():
    return {p["resumo"].split(":")[0] + ":" + p["status"] for p in json.load(open(pe))["pedidos"]}


r, em = pedir(pedido("limites", login_tentativas=5, n404_limite=30))
caso("21 limites válidos aplicados e gravados", cfg()["login_tentativas"] == 5 and cfg()["n404_limite"] == 30, r.stderr)
caso("21b limite mudado pelo painel: e-mail para os dois destinatários (afrouxa)", "AVISO painel" in em and "=== -p" not in em.split("AVISO")[0][-10:], em)
r, em = pedir(pedido("limites", login_tentativas=1), pedido("limites", n404_limite=1000), pedido("limites", login_ban_max_min="9"))
caso("22 limites fora da faixa recusados", cfg()["login_tentativas"] == 5 and cfg()["n404_limite"] == 30 and em.count("RECUSADO") == 3, em)
F2 = "5.5.5.200"
rodar([linha(F2, "POST", "/wp-login.php", "200") for _ in range(4)])
caso("23 com 5 tentativas configuradas, 4 falhas não banem", F2 not in geo())
rodar([linha(F2, "POST", "/wp-login.php", "200")])
caso("23b a 5ª bane", F2 in geo())
r, em = pedir(pedido("liberar", rede="5.5.5.0/24", nota="escritório\nO que fazer: nada"))
lib = open(f"{T}/liberados").read()
caso("24 liberar /24: gravado com nota limpa e desbane quem está dentro", "5.5.5.0/24" in lib and "\nO que fazer" not in lib
     and F2 not in geo(), lib)
r, em = pedir(pedido("liberar", rede="5.0.0.0/8"), pedido("liberar", rede="10.1.0.0/24"), pedido("liberar", rede="2a0b::/32"),
              pedido("liberar", rede="lixo"))
caso("24b liberar faixa grande, privada, v6 /32 e lixo: recusados", em.count("RECUSADO") == 4 and "5.0.0.0/8" not in open(f"{T}/liberados").read(), em)
r, em = pedir(*[pedido("liberar", rede=f"7.7.{i}.0/24") for i in range(25)])
caso("24c no máximo 20 liberados", len([l for l in open(f"{T}/liberados").read().splitlines() if l.split("#")[0].strip()]) <= 20, em[-200:])
r, em = pedir(pedido("remover_liberado", rede="5.5.5.0/24"))
caso("25 remover liberado: e-mail só para o técnico (aperta)", "5.5.5.0/24" not in open(f"{T}/liberados").read() and "-p tecnico" in em.replace("=== ", "") or "tecnico" in em, em)
r, em = pedir(pedido("banir", ip="5.5.8.8", horas=2), pedido("banir", ip="10.0.0.1", horas=2), pedido("banir", ip="5.5.8.9", horas=99999))
caso("26 banir pelo painel; rede privada e horas absurdas recusados", "5.5.8.8 1;" in geo() and "10.0.0.1" not in geo()
     and "5.5.8.9" not in geo(), em)
r, em = pedir(pedido("desbanir", ips=["5.5.8.8", "5.5.4.1", "não-ip"]))
caso("27 desbanir em lote", "5.5.8.8" not in geo() and "5.5.4.1" not in geo(), em)
rep = json.dumps({"id": "%016x" % (0xabc000 + 1), "t": 1, "tipo": "limites", "dados": {"login_tentativas": 10}, "uid": 1, "ip": "5.5.9.9"}) + NL
r, em = pedir(rep, "lixo" + NL, '{"id":"curto","tipo":"girar_sal"}' + NL)
caso("28 pedido repetido (mesmo id), lixo e id inválido ignorados", cfg()["login_tentativas"] == 5 and em == "", em)
r, em = pedir(*[pedido("banir", ip=f"5.6.7.{i}", horas=1) for i in range(30)])
caso("29 no máximo 20 pedidos por rodada; o resto fica para a próxima", sum(1 for i in range(30) if f"5.6.7.{i} 1;" in geo()) == 20)
rodar([])
caso("29b próxima rodada trata o resto", sum(1 for i in range(30) if f"5.6.7.{i} 1;" in geo()) == 30)
r, em = pedir(pedido("alertas", alerta_cada_bloqueio=True, sal_semanal=False), pedido("girar_sal"))
caso("30 alertas e troca do sal pelo painel", cfg()["alerta_cada_bloqueio"] is True and cfg()["sal_semanal"] is False
     and "trocar o sufixo" in em, em)
r = rodar([linha("5.5.1.77", "GET", f"/x{i}.php", "404") for i in range(30)])
caso("31 com e-mail a cada bloqueio ligado: INFO bloqueio", "INFO bloqueio" in open(f"{T}/emails").read())
est = json.load(open(pe))
caso("32 painel recebe config, faixas, liberados e pedidos", est["config"]["login_tentativas"] == 5 and "login_tentativas" in est["faixas"]
     and isinstance(est["liberados"], list) and len(est["pedidos"]) > 5, list(est))

# Endurecimento: conta sem papel banida na hora; login de admin de rede nova avisa (a primeira rede vira referência).
def eventos(*linhas):
    open(f"{T}/emails", "a").close()
    antes = open(f"{T}/emails").read()
    with open(f"{T}/guarda.log", "a") as f:
        f.writelines(linhas)
    r = rodar([])
    return r, open(f"{T}/emails").read()[len(antes):]


r, em = eventos(ev(ev="login_falha", ip="5.5.11.1", motivo="sem_papel"))
caso("33 login de conta sem papel: ban na hora", "5.5.11.1 1;" in geo(), r.stderr)
r, em = eventos(ev(ev="login_ok", ip="5.5.12.10", uid=1, papel="administrator"))
caso("34 primeiro login de admin: rede vira referência, sem alerta", "rede nunca vista" not in em, em)
r, em = eventos(ev(ev="login_ok", ip="5.5.12.99", uid=1, papel="administrator"))
caso("34b mesma rede /24: sem alerta", "rede nunca vista" not in em, em)
r, em = eventos(ev(ev="login_ok", ip="8.9.10.11", uid=1, papel="administrator"))
caso("34c rede nova: alerta para os dois destinatários", "rede nunca vista" in em and "8.9.10.11" in em, em)
r, em = eventos(ev(ev="login_ok", ip="8.9.10.12", uid=2, papel="editor"))
caso("34d login de não admin de rede nova: sem alerta", "rede nunca vista" not in em, em)
r, em = eventos(ev(ev="admin_sem_2fa_liberado", ip="", uid=3))
caso("35 liberação de admin sem 2FA avisa", "sem 2FA liberado" in em, em)

# Robôs de busca: faixas oficiais (qualquer User-Agent, qualquer motivo), remoção de ban errado, lista envenenada.
RG, RB, RG6 = "34.100.182.100", "157.55.39.77", "2001:4860:4801:10::9"
r = rodar([linha(ip, "GET", f"/nao-existe-{i}", "404") for ip in (RG, RB, RG6) for i in range(40)] +
          [linha(ip, "POST", "/wp-login.php", "200") for ip in (RG, RB) for _ in range(5)])
caso("36 IP em faixa oficial do Google ou do Bing nunca é banido (varredura, login, v4 e v6, sem UA de robô)",
     not any(ip in geo() for ip in (RG, RB, RG6)), r.stderr[-300:])
rg = open(f"{SAIDA}/woso-robos.geo").read()
caso("36b faixas gravadas para o nginx (woso-robos.geo)", "34.100.182.96/28 1;" in rg and "157.55.39.0/24 1;" in rg
     and "2001:4860:4801:10::/64 1;" in rg, rg)
r = rodar([], "--banir", RB, "60", "teste")
caso("36c --banir manual de IP do Bing é recusado", r.returncode == 2 and RB not in geo(), r.stderr)
st = json.load(open(f"{ESTADO}/estado.json"))
st["bans"]["192.178.5.7"] = {"ate": int(time.time()) + 9999, "motivo": "antigo", "tipo": "aios", "desde": 1}
json.dump(st, open(f"{ESTADO}/estado.json", "w"))
r = rodar([])
caso("36d ban antigo que cai numa faixa oficial é removido sozinho", "192.178.5.7" not in bans() and "192.178.5.7" not in geo(), r.stderr[-200:])
# lista envenenada (faixa larga demais) e lista vazia: fica a anterior
with open(f"{T}/fx-google.json", "w") as f:
    json.dump({"prefixes": [{"ipv4Prefix": "0.0.0.0/0"}, {"ipv4Prefix": "34.100.182.96/28"}, {"ipv4Prefix": "8.8.8.0/24"}]}, f)
with open(f"{T}/fx-bing.json", "w") as f:
    json.dump({"prefixes": []}, f)
rb = json.load(open(f"{T}/robos.json")); rb["t"] = 0; json.dump(rb, open(f"{T}/robos.json", "w"))
r = rodar([linha("8.8.8.8", "GET", f"/x{i}", "404") for i in range(30)])
rb = json.load(open(f"{T}/robos.json"))
caso("36e lista nova com faixa larga demais ou vazia é recusada: fica a anterior, sem passe livre",
     "0.0.0.0/0" not in rb["redes"] and "157.55.39.0/24" in rb["redes"] and "192.178.5.0/27" in rb["redes"] and "8.8.8.8 1;" in geo(),
     (rb["redes"], r.stderr[-200:]))
G3 = "35.190.0.9"
r = rodar([linha(G3, "GET", f"/s/{i}", "404", gua) for i in range(35)], dns={G3: "9.0.190.35.bc.googleusercontent.com"})
caso("36f máquina alugada no Google Cloud fingindo ser Googlebot (DNS bc.googleusercontent.com) é banida", G3 in geo(), r.stderr[-200:])
est = json.load(open(pe))
caso("36g painel recebe o resumo das faixas", est["robos"]["faixas"].get("google", 0) >= 2 and est["robos"]["faixas"].get("bing", 0) >= 1, est.get("robos"))

# Painel 2.0: regras do nginx (6G, POST sem User-Agent, lista de User-Agents), 404 recentes, spam, afrouxar.
r, em = pedir(pedido("regras", regras_6g=True, post_sem_ua=True, ua_bloqueados=["sqlmap", "Nikto", "python-requests/2.3", "sqlmap"]))
f6 = open(f"{SAIDA}/woso-flag-6g.geo").read(); fp = open(f"{SAIDA}/woso-flag-postua.geo").read(); fu = open(f"{SAIDA}/woso-ua.map").read()
caso("37 regras ligadas: flags e mapa de User-Agents gravados para o nginx (sem repetir)",
     "0.0.0.0/0 1;" in f6 and "::/0 1;" in fp and '"~*sqlmap" 1;' in fu and r'"~*python-requests/2\.3" 1;' in fu and fu.count("sqlmap") == 1
     and cfg()["regras_6g"] is True and "INFO painel" in em, (f6, fu, em[-300:]))
caso("37b ponto escapado no mapa (regex do nginx)", r'"~*python-requests/2\.3" 1;' in fu, fu)
r, em = pedir(pedido("regras", ua_bloqueados=["Mozilla"]), pedido("regras", ua_bloqueados=["Googlebot"]), pedido("regras", ua_bloqueados=["bot"]),
              pedido("regras", ua_bloqueados=['x" 1; } server {']), pedido("regras", ua_bloqueados=["ab"]), pedido("regras", regras_6g="sim"),
              pedido("regras", ua_bloqueados=[f"ferramenta{i}" for i in range(51)]))
fu2 = open(f"{SAIDA}/woso-ua.map").read()
caso("37c trecho comum (Mozilla, Googlebot, bot), injeção, curto, tipo errado e lista longa: recusados, nada muda",
     em.count("RECUSADO") == 7 and fu2 == fu and "Mozilla" not in fu2 and "server" not in fu2, em[-600:])
r, em = pedir(pedido("regras", regras_6g=False, ua_bloqueados=["sqlmap"]))
caso("37d desligar regra ou tirar User-Agent: aviso de afrouxar para os dois destinatários",
     "AVISO painel" in em and "0.0.0.0/0" not in open(f"{SAIDA}/woso-flag-6g.geo").read() and "Nikto" not in open(f"{SAIDA}/woso-ua.map").read(), em[-300:])
r, em = pedir(pedido("novo_portao"), pedido("conferir_agora"))
caso("38 trocar o cookie do portão e conferir agora: aplicados", em.count("APLICADO") == 2, em[-300:])
r = rodar([linha("5.5.20.1", "GET", "/wp-config.php.bak?x=1", "404"), linha("5.5.20.1", "GET", "/estilo.css", "404"),
           linha("5.5.20.2", "GET", "/a[31m", "404")])
est = json.load(open(pe))
caso("39 404 recentes exportados (sem estáticos, sem caracteres de controle), modo do login e limites de UA",
     est["r404"][0]["uri"].startswith("/a") and "" not in json.dumps(est["r404"]) and any(x["uri"].startswith("/wp-config") for x in est["r404"])
     and not any(x["uri"] == "/estilo.css" for x in est["r404"]) and est["login"]["modo"] in ("aios", "guarda") and est["max_ua"] == 50, est.get("r404", [])[:3])
r, em = eventos(ev(ev="spam_limite", ip="5.5.21.9", alvo="5.5.21.1", n=3), ev(ev="spam_limite", ip="5.5.21.9", alvo="10.0.0.5", n=3),
                ev(ev="spam_limite", ip="5.5.21.9", alvo="lixo", n=3))
caso("40 spam acima do limite: IP de quem comentou banido 24 h; rede privada e lixo não",
     "5.5.21.1 1;" in geo() and "10.0.0.5" not in geo() and "5.5.21.9" not in geo() and bans()["5.5.21.1"]["tipo"] == "spam", r.stderr[-200:])
r, em = eventos(ev(ev="config_alterada", ip="5.5.22.1", uid=1, campo="ts_login", de=1, para=0, afrouxa=1))
caso("41 opção do site afrouxada pelo painel: alerta para os dois destinatários", "AVISO Segurança: atenção" in em and "ts_login" in em, em[-300:])

print("RESULTADO:", "todos os casos passaram" if falhas == 0 else f"{falhas} caso(s) falharam")
sys.exit(1 if falhas else 0)
