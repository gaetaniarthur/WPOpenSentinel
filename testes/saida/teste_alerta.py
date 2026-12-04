#!/usr/bin/env python3
"""Testes do alerta de saída (backlog 071, camada 1) com registros falsos no formato real (rsyslog do kernel, DNS da
VPS e app.log do woso-saida-registro). Rodam num container descartável (testes/saida/rodar.sh)."""
import json
import os
import subprocess
import sys
import tempfile
import time

PY = "/repo/host/usr/local/lib/woso-saida/alerta.py"
T = tempfile.mkdtemp(prefix="saida-")
BIN = f"{T}/bin"
os.makedirs(BIN)
with open(f"{BIN}/woso-enviar-alerta", "w") as f:
    f.write(f'#!/bin/sh\n{{ echo "=== $*"; cat; }} >> {T}/emails\n')
os.chmod(f"{BIN}/woso-enviar-alerta", 0o755)
falhas = 0
base_t = [int(time.time()) - 3600]


def ts(dt=0):
    base_t[0] += dt
    # mesmo formato do rsyslog (hora local com fuso); aqui em UTC, como o container de teste
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00", time.gmtime(base_t[0]))


def rede(dst, porta, src="172.28.10.4", bloq=False):
    pre = "woso-saida-bloq" if bloq else "woso-saida"
    return (f"{ts(1)} srv kernel: {pre}: IN=br-x OUT=eth0 MAC=x SRC={src} DST={dst} LEN=60 TOS=0x00 PREC=0x00 TTL=63 "
            f"ID=1 DF PROTO=TCP SPT=40000 DPT={porta} WINDOW=64240 RES=0\n")


def dns(nome, ip):
    return f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(base_t[0]))} A {nome} {ip}\n"


def app(host):
    return json.dumps({"t": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(base_t[0])), "m": "GET", "h": host,
                       "p": 0, "s": "https", "r": "200", "o": "core"}) + "\n"


def escreve(arq, *linhas):
    with open(f"{T}/{arq}", "a") as f:
        f.writelines(linhas)


def rodar(*args):
    open(f"{T}/emails", "a").close()
    antes = open(f"{T}/emails").read()
    env = dict(os.environ, WOSO_SAIDA_DIR=T, WOSO_SAIDA_APP=f"{T}/app.log", ESTADO=f"{T}/estado",
               PATH=f"{BIN}:{os.environ['PATH']}")
    r = subprocess.run([sys.executable, "-I", PY, *args], env=env, capture_output=True, text=True, timeout=60)
    return r, open(f"{T}/emails").read()[len(antes):]


def caso(nome, cond, det=""):
    global falhas
    print(("OK      " if cond else "FALHOU  ") + nome + ("" if cond else f"\n        {str(det)[:600]}"))
    falhas += 0 if cond else 1


# Histórico (vira referência): api.wordpress.org e my.elementor.com na rede e na API.
escreve("dns.log", dns("api.wordpress.org", "66.6.42.251"), dns("my.elementor.com", "104.18.179.120"))
escreve("rede.log", rede("66.6.42.251", 443), rede("104.18.179.120", 443))
escreve("app.log", app("api.wordpress.org"))
for a in ("bloqueio.log",):
    escreve(a)
r, em = rodar()
caso("1 primeira rodada: referência e leitura a partir de agora, sem alerta", r.returncode == 0 and em == "", r.stderr)

escreve("dns.log", dns("api.wordpress.org", "66.6.42.250"))
escreve("rede.log", rede("66.6.42.250", 443), rede("104.18.179.120", 443), rede("172.28.10.3", 6379), rede("10.0.0.5", 25))
r, em = rodar()
caso("2 domínio conhecido (outro IP), rede privada: sem alerta", em == "", em)

escreve("dns.log", dns("sample.exemplo-cc.hair", "93.184.216.34"))
escreve("rede.log", rede("93.184.216.34", 80))
r, em = rodar()
caso("3 HTTP sem criptografia fora da API: CRITICO", "CRITICO" in em and "HTTP sem criptografia" in em and "exemplo-cc.hair" in em, em)

escreve("dns.log", dns("ident.me", "5.9.17.229"), dns("api.ipify.org", "104.26.12.205"))
escreve("rede.log", rede("5.9.17.229", 80), rede("104.26.12.205", 80))
r, em = rodar()
caso("4 serviços de IP do AIOS na porta 80: exceção, sem alerta", em == "", em)

escreve("dns.log", dns("downloads.novoplugin.com", "5.6.0.50"))
escreve("app.log", app("downloads.novoplugin.com"))
escreve("rede.log", rede("5.6.0.50", 443))
r, em = rodar()
caso("5 domínio novo pela API do WordPress: sem alerta (a camada 3 cuida)", em == "", em)

escreve("dns.log", dns("ferramenta.estranha.dev", "5.6.0.9"))
escreve("rede.log", rede("5.6.0.9", 443))
r, em = rodar()
caso("6 domínio nunca visto, fora da API: CRITICO", "NUNCA visto" in em and "estranha.dev" in em, em)
escreve("rede.log", rede("5.6.0.9", 443))
r, em = rodar()
caso("6b o mesmo de novo: não repete", em == "", em)

escreve("dns.log", dns("abc.trycloudflare.com", "104.16.231.132"))
escreve("app.log", app("abc.trycloudflare.com"))
escreve("rede.log", rede("104.16.231.132", 443))
r, em = rodar()
caso("7 túnel conhecido: CRITICO mesmo pela API", "MALICIOSO" in em and "trycloudflare" in em, em)

escreve("bloqueio.log", rede("1.1.1.1", 853, bloq=True))
escreve("rede.log", rede("1.1.1.1", 853))
r, em = rodar()
caso("8 porta proibida recusada pelo filtro: CRITICO uma vez (sem duplicar)", em.count("RECUSADA") == 1 and "NUNCA" not in em, em)

escreve("rede.log", "lixo sem formato\n", rede("8.8.8.8", 443, src="10.9.9.9"))
r, em = rodar()
caso("9 lixo e origem fora da rede do app: ignorados", r.returncode == 0 and em == "", em + r.stderr)

os.rename(f"{T}/rede.log", f"{T}/rede.log.1")
escreve("dns.log", dns("outro.cc-novo.top", "5.6.0.77"))
escreve("rede.log", rede("5.6.0.77", 80))
r, em = rodar()
caso("10 depois de girar o registro, lê o arquivo novo do começo", "cc-novo.top" in em, em)

r, em = rodar("--seco")
caso("11 --seco roda sem enviar", r.returncode == 0 and em == "", r.stderr)
print("RESULTADO:", "todos os casos passaram" if falhas == 0 else f"{falhas} caso(s) falharam")
sys.exit(1 if falhas else 0)
