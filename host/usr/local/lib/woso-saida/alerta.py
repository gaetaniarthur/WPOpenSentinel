#!/usr/bin/python3 -I
"""Alerta de saída suspeita do site (backlog 071, camada 1). Roda no HOST como root a cada 5 min
(woso-saida-alerta.timer). Só lê os registros da observação passiva da saída (backlog 040) e manda e-mail.

O registro de rede cobre também as conexões feitas fora da API do WordPress.

Regras (CRITICO para os dois destinatários, um e-mail por rodada, cada achado repetido no máximo a cada 6 h):
  1. conexão recusada pelo filtro da saída (porta diferente de 80/443; /var/log/woso-saida/bloqueio.log);
  2. HTTP sem criptografia (porta 80) para destino que não passou pela API do WordPress nos 10 min em volta e não
     está nas exceções (serviços de IP do AIOS, até a fase 5);
  3. HTTPS para destino conhecido como malicioso ou de túnel (lista abaixo), sempre;
  4. HTTPS para domínio NUNCA visto (referência: os últimos 45 dias, sem os maliciosos) que não passou pela API do
     WordPress nos 10 min em volta.
O nome do destino vem do registro de DNS da VPS (respostas reais), nunca de consulta nova.
Uso: alerta.py | --seco | --referencia | --replay DESDE (AAAA-MM-DD; referência com o que veio antes, sem e-mail)
Testes: WOSO_SAIDA_DIR=<dir com rede.log, dns.log, bloqueio.log> WOSO_SAIDA_APP=<app.log> ESTADO=<dir> (testes/saida)
"""
import datetime
import glob
import gzip
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

DIR = os.environ.get("WOSO_SAIDA_DIR", "/var/log/woso-saida")
APP = os.environ.get("WOSO_SAIDA_APP", "")
ESTADO = os.environ.get("ESTADO", "/var/lib/woso-saida-alerta")
REDE_APP = ipaddress.ip_network(os.environ.get("WOSO_SAIDA_REDE", "172.28.10.0/24"))
JANELA_API = 600
REPETIR = 6 * 3600
DIAS_REFERENCIA = 45
EXCECOES_80 = {"ip-api.com", "ident.me", "tnedi.me", "ipecho.net", "ipify.org", "ipinfo.io"}   # AIOS, até a fase 5
PROPRIOS = {"example.org"}
MALICIOSOS = ("ductot.hair", "mangsud.org", "serveousercontent.com", "serveo.net", "ohmymex.dev", "trycloudflare.com",
              "bommelbeef.nl", "adminer.org", "ngrok.io", "ngrok-free.app", "ngrok.app", "loca.lt", "localtunnel.me",
              "pinggy.link", "pinggy.online", "transfer.sh", "pastebin.com", "paste.ee", "githubusercontent.com",
              "github.com", "gitlab.com", "bitbucket.org", "raw.githack.com", "anonfiles.com", "temp.sh")
SEGUNDO_NIVEL = {"com", "net", "org", "gov", "edu", "mil", "co", "ind", "art", "blog", "nom", "app", "dev", "eco", "leg",
                 "jus", "mp", "tur", "inf", "srv", "tv"}
REDE_RE = re.compile(r"^(\S+) .*?woso-saida(?:-bloq)?: .*?SRC=(\S+) DST=(\S+) .*?PROTO=(\S+)(?: SPT=\d+ DPT=(\d+))?")
DNS_RE = re.compile(r"^(\S+) (?:A|AAAA|CNAME) (\S+) (.*)$")


def agora():
    return int(time.time())


def quando(texto):
    try:
        return int(datetime.datetime.fromisoformat(texto.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return 0


def dominio(nome):
    try:
        ipaddress.ip_address(nome)
        return nome
    except ValueError:
        pass
    p = nome.lower().rstrip(".").split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in SEGUNDO_NIVEL:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def malicioso(nome):
    if os.environ.get("WOSO_SAIDA_SEM_LISTA"):            # teste: só as regras genéricas
        return False
    n = nome.lower()
    return any(n == m or n.endswith("." + m) for m in MALICIOSOS)


def log(msg):
    try:
        subprocess.run(["logger", "-t", "woso-saida-alerta", "--", msg], check=False, timeout=10)
    except Exception:
        pass
    if not os.environ.get("INVOCATION_ID"):
        print(msg, file=sys.stderr)


def ler_json(nome, padrao):
    try:
        with open(os.path.join(ESTADO, nome), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return padrao


def gravar_json(nome, dado):
    os.makedirs(ESTADO, mode=0o700, exist_ok=True)
    caminho = os.path.join(ESTADO, nome)
    with open(os.open(caminho + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(dado, f, separators=(",", ":"))
    os.replace(caminho + ".tmp", caminho)


def app_log():
    if APP:
        return APP
    r = subprocess.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "example_woso-logs"],
                       capture_output=True, text=True, timeout=30, check=False)
    return os.path.join(r.stdout.strip(), "saida", "app.log") if r.returncode == 0 else ""


def novas_linhas(caminho, estado, chave):
    """Linhas novas desde a última leitura (inode + posição); arquivo girado: recomeça do início."""
    try:
        f = open(caminho, "rb")
    except OSError:
        return []
    with f:
        st = os.fstat(f.fileno())
        pos = estado["pos"].get(chave, {})
        inicio = pos.get("pos", 0) if pos.get("ino") == st.st_ino and pos.get("pos", 0) <= st.st_size else 0
        f.seek(inicio)
        dados = f.read(32 * 1024 * 1024)
        fim = dados.rfind(b"\n") + 1
        estado["pos"][chave] = {"ino": st.st_ino, "pos": inicio + fim}
    return dados[:fim].decode("utf-8", "replace").splitlines()


def todas_as_linhas(base):
    """Arquivo atual e girados (.1, .N.gz), do mais antigo ao mais novo (referência e replay)."""
    arqs = sorted(glob.glob(base + ".*"), key=lambda a: -int(re.search(r"\.(\d+)", a[len(base):]).group(1))
                  if re.search(r"\.(\d+)", a[len(base):]) else 0)
    for a in arqs + [base]:
        try:
            abrir = gzip.open if a.endswith(".gz") else open
            with abrir(a, "rt", encoding="utf-8", errors="replace") as f:
                yield from f
        except OSError:
            continue


class Analise:
    def __init__(self, estado):
        self.e = estado
        self.achados = []

    def dns(self, linha):
        m = DNS_RE.match(linha)
        if not m:
            return
        t = quando(m.group(1))
        for ip in m.group(3).split():
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            self.e["ipnome"][ip] = [m.group(2).lower().rstrip("."), t]

    def app(self, linha):
        try:
            j = json.loads(linha)
            self.e["api"][str(j["h"]).lower()] = quando(j["t"])
        except (ValueError, KeyError, TypeError):
            pass

    def na_api(self, nome, t):
        v = self.e["api"].get(nome)
        return v is not None and abs(v - t) <= JANELA_API

    def rede(self, linha, bloqueada):
        m = REDE_RE.match(linha)
        if not m:
            return
        t, src, dst, proto, porta = quando(m.group(1)), m.group(2), m.group(3), m.group(4), m.group(5)
        try:
            if ipaddress.ip_address(src) not in REDE_APP or ipaddress.ip_address(dst).is_private:
                return
        except ValueError:
            return
        nome = self.e["ipnome"].get(dst, [dst])[0]
        dom = dominio(nome)
        rotulo = f"{nome} ({dst}:{porta or proto})" if nome != dst else f"{dst}:{porta or proto}"
        if not bloqueada and porta not in ("80", "443"):
            return                                         # porta proibida: quem avisa é a linha do bloqueio.log
        if bloqueada:
            self.achou(t, f"bloq:{dom}:{porta}", f"conexão RECUSADA pelo filtro (porta {porta or proto}): {rotulo}")
        elif malicioso(nome):
            self.achou(t, f"mal:{dom}", f"conexão para destino MALICIOSO ou de túnel: {rotulo}")
        elif porta == "80":
            if dom not in EXCECOES_80 and dom not in PROPRIOS and not self.na_api(nome, t):
                self.achou(t, f"http:{dom}", f"HTTP sem criptografia, fora da API do WordPress: {rotulo}")
        elif dom not in self.e["conhecidos"] and dom not in PROPRIOS and not self.na_api(nome, t):
            self.achou(t, f"novo:{dom}", f"destino NUNCA visto, fora da API do WordPress: {rotulo}")
            self.e["conhecidos"][dom] = t                # avisa uma vez; depois passa a conhecido
        if dom in self.e["conhecidos"]:
            self.e["conhecidos"][dom] = max(self.e["conhecidos"][dom], t)

    def achou(self, t, chave, texto):
        ult = self.e["alertados"].get(chave, 0)
        if t - ult >= REPETIR:
            self.e["alertados"][chave] = t
            self.achados.append((t, texto))


def estado_vazio():
    return {"pos": {}, "ipnome": {}, "api": {}, "conhecidos": {}, "alertados": {}}


def referencia(ate=None):
    """Domínios conhecidos: tudo o que a rede do app acessou (rede e API) nos últimos 45 dias, sem os maliciosos."""
    e = estado_vazio()
    a = Analise(e)
    limite_ini = agora() - DIAS_REFERENCIA * 86400
    for l in todas_as_linhas(os.path.join(DIR, "dns.log")):
        a.dns(l)
    for l in todas_as_linhas(os.path.join(DIR, "rede.log")):
        m = REDE_RE.match(l)
        if not m:
            continue
        t = quando(m.group(1))
        if t < limite_ini or (ate and t >= ate):
            continue
        nome = e["ipnome"].get(m.group(3), [m.group(3)])[0]
        if not malicioso(nome):
            e["conhecidos"][dominio(nome)] = t
    app = app_log()
    if app:
        for l in todas_as_linhas(app):
            try:
                j = json.loads(l)
                t = quando(j["t"])
                if t >= limite_ini and not (ate and t >= ate) and not malicioso(str(j["h"])):
                    e["conhecidos"][dominio(str(j["h"]).lower())] = t
            except (ValueError, KeyError, TypeError):
                continue
    return e


def enviar(achados):
    linhas = sorted(achados)[:10]
    corpo = ("O quê: o site tentou falar com a internet de um jeito suspeito (pode ser código malicioso no site)\n"
             f"Quando: {time.strftime('%Y-%m-%d %H:%M %Z')}\n"
             "O que fazer: avisar o responsável técnico já; não apagar nada; conferir com woso-saida-relatorio --dias 1\n"
             "--- log ---\n" + "\n".join(f"{time.strftime('%d/%m %H:%M', time.localtime(t))} {x}"[:300] for t, x in linhas)
             + (f"\n... e mais {len(achados) - 10}" if len(achados) > 10 else "") + "\n")
    try:
        r = subprocess.run(["woso-enviar-alerta", f"CRITICO saída suspeita do site: {len(achados)} achado(s)"], input=corpo,
                           text=True, timeout=60, check=False, env=dict(os.environ, WOSO_ALERTA_ORIGEM="woso-saida-alerta"))
        return r.returncode == 0
    except Exception as e:  # noqa: BLE001
        log(f"envio falhou: {e}")
        return False


def main(argv):
    os.umask(0o077)
    if argv[:1] == ["--referencia"]:
        e = referencia()
        e_antigo = ler_json("estado.json", estado_vazio())
        e["pos"] = e_antigo.get("pos", {})
        gravar_json("estado.json", e)
        log(f"referência: {len(e['conhecidos'])} domínios conhecidos (últimos {DIAS_REFERENCIA} dias, sem maliciosos)")
        return 0
    if argv[:1] == ["--replay"] and len(argv) == 2:
        desde = quando(argv[1] + "T00:00:00-03:00")
        e = referencia(ate=desde)
        a = Analise(e)
        eventos = []
        for nome, bloq in (("dns.log", None), ("app", None), ("rede.log", False), ("bloqueio.log", True)):
            caminho = app_log() if nome == "app" else os.path.join(DIR, nome)
            for l in todas_as_linhas(caminho):
                t = quando(l.split(" ", 1)[0]) if nome != "app" else quando(json.loads(l).get("t", "")) if l.startswith("{") else 0
                if t >= desde:
                    eventos.append((t, nome, bloq, l))
        for t, nome, bloq, l in sorted(eventos, key=lambda x: x[0]):
            if nome == "dns.log":
                a.dns(l)
            elif nome == "app":
                a.app(l)
            else:
                a.rede(l, bloq)
        for t, x in a.achados:
            print(time.strftime("%d/%m %H:%M", time.localtime(t)), x)
        print(f"replay desde {argv[1]}: {len(a.achados)} alerta(s); {len(e['conhecidos'])} domínios na referência")
        return 0
    seco = argv[:1] == ["--seco"]
    if argv and not seco:
        print(__doc__, file=sys.stderr)
        return 2
    e = ler_json("estado.json", None)
    if e is None:
        e = referencia()
        log(f"primeira rodada: referência com {len(e['conhecidos'])} domínios; leitura começa agora")
        for nome in ("dns.log", "rede.log", "bloqueio.log"):
            novas_linhas(os.path.join(DIR, nome), e, nome)          # pula o passado
        if app_log():
            novas_linhas(app_log(), e, "app")
        gravar_json("estado.json", e)
        return 0
    a = Analise(e)
    for l in novas_linhas(os.path.join(DIR, "dns.log"), e, "dns.log"):
        a.dns(l)
    app = app_log()
    for l in (novas_linhas(app, e, "app") if app else []):
        a.app(l)
    for l in novas_linhas(os.path.join(DIR, "rede.log"), e, "rede.log"):
        a.rede(l, False)
    for l in novas_linhas(os.path.join(DIR, "bloqueio.log"), e, "bloqueio.log"):
        a.rede(l, True)
    t = agora()
    e["ipnome"] = dict(sorted(e["ipnome"].items(), key=lambda kv: -kv[1][1])[:50000])
    e["api"] = {h: v for h, v in e["api"].items() if t - v < 86400}
    e["alertados"] = {k: v for k, v in e["alertados"].items() if t - v < 7 * 86400}
    if a.achados and not seco:
        if not enviar(a.achados):
            return 1                                       # estado não gravado: a próxima rodada relê e tenta de novo
        log(f"alerta enviado: {len(a.achados)} achado(s)")
    for t0, x in a.achados:
        log(("[seco] " if seco else "") + x)
    if not seco:
        gravar_json("estado.json", e)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
