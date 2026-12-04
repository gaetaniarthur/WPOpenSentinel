#!/usr/bin/python3 -I
"""Banidor do WP OpenSentinel (fase 2; docs/manual.md). Substitui, fora do PHP, o bloqueio de login, o bloqueio por
404, o Smart 404 e a lista de bloqueio permanente do AIOS.

Roda no HOST como root a cada minuto (woso-banidor.timer, pelo wrapper /usr/local/sbin/woso-banidor, com flock).
Lê só as linhas novas do log de acesso do nginx (docker logs --since) e grava a lista de banidos que o nginx inclui
(snippets/woso-banidos.geo; o "geo" usa o IP real do visitante, depois do real_ip). Banido recebe 403 em tudo, antes
do PHP. Recarrega o nginx (gracioso) só quando a lista muda, depois de "nginx -t"; se o teste falhar, volta a lista.

Regras (iguais ou mais firmes que o AIOS de hoje)
  login: POST no wp-login.php ou no endereço secreto com resposta 200/403 (formulário de volta = senha errada).
         3 falhas em 10 min: ban de 10 min, dobrando a cada reincidência em 24 h, até 120 min (o AIOS: 10 a 120).
  404:   404/403 fora de arquivos estáticos (imagem, css, js, fonte: página com imagem quebrada não bane visitante).
         20 em 10 min (o Smart 404 do AIOS): 10 min, 1 h, 6 h, 24 h; 5 bans em 7 dias: 30 dias.
  PHP:   eventos do mu-plugin woso-guarda.php (volume woso-logs, guarda.log): usuário inexistente, nome proibido e
         isca preenchida banem na hora (como o AIOS), com a mesma escada do login. Toda linha válida é copiada para
         /var/log/woso-guarda/eventos.log (root 640): a auditoria fica fora do alcance do PHP.
  manual: --banir IP [minutos] (padrão 30 dias); --importar-aios (lista permanente do AIOS, expira em 90 dias).
Configuração (painel "Segurança"): o PHP só PEDE (guarda-pedidos.log no volume woso-logs, uma linha JSON por pedido,
  já confirmada com o código 2FA no painel); quem aplica é este script, com limites fixos aqui (o painel não consegue
  zerar a proteção) e e-mail para o dono a cada mudança (o que afrouxa vai para os dois destinatários). Valores em
  /etc/woso-guarda/banidor.json (root 600); liberados em /etc/woso-guarda/liberados. Pedidos: banir, desbanir,
  liberar, remover_liberado, limites, alertas, girar_sal. Também: e-mail a cada bloqueio (opcional) e troca semanal
  do sufixo dos salts (o "salt postfix" do AIOS; derruba as sessões; padrão ligado).
Painel: a cada rodada grava guarda-estado.json (root 644) no volume woso-logs, que o painel "Segurança" do admin só lê:
  resumo do sentinela, banidos e as últimas linhas da auditoria. O PHP não consegue alterar esse arquivo.
Robôs de busca (SEO é prioridade), quatro travas independentes:
  1. faixas OFICIAIS de IP do Google (rastreadores comuns, especiais e buscas acionadas por usuário) e do Bing,
     baixadas uma vez por dia dos endereços publicados por eles e guardadas em robos-faixas.json; IP nessas faixas
     nunca é banido, por nenhum motivo, com qualquer User-Agent; lista nova inválida ou vazia: fica a anterior;
  2. DNS reverso + direto para quem se apresenta como robô (Google, Bing, Apple, DuckDuckGo, Yandex), só com os
     domínios que o Google e o Bing documentam (googlebot.com, google.com, gae.googleusercontent.com, search.msn.com;
     o googleusercontent.com genérico fica de fora: é o DNS de qualquer máquina alugada no Google Cloud);
  3. o nginx recebe as mesmas faixas (snippets/woso-robos.geo) e NUNCA responde o 403 de banido a elas, mesmo que
     um ban errado exista;
  4. a cada rodada, ban que caia numa faixa oficial é removido e registrado.
Nunca bane (ordem de checagem): liberados (/etc/woso-guarda/liberados, um IP ou faixa por linha), redes privadas e
do próprio servidor, faixas da Cloudflare (se o IP real quebrar, banir a Cloudflare derrubaria o site), robôs de busca
verificados por DNS reverso e direto (Google, Bing, Apple, DuckDuckGo, Yandex), e IP com login bem-sucedido nas
últimas 24 h (só para o 404). Freio de segurança: mais de 300 bans novos numa rodada = nada aplicado e CRITICO.
Uso: banidor.py | --seco | --listar | --banir IP [MIN] MOTIVO | --desbanir IP | --importar-aios | --estado
Testes: WOSO_BANIDOR_LOG=<arquivo com linhas do docker logs --timestamps> ESTADO=<dir> SAIDA=<dir>
        WOSO_BANIDOR_SEM_NGINX=1 WOSO_BANIDOR_DNS=<json ip->nome> (testes/guarda/teste_banidor.py)
"""
import calendar
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time

ESTADO = os.environ.get("ESTADO", "/var/lib/woso-banidor")
SAIDA = os.environ.get("SAIDA", "/srv/woso-config/nginx/snippets")
GEO = "woso-banidos.geo"
LIBERADOS_ARQ = os.environ.get("WOSO_BANIDOR_LIBERADOS", "/etc/woso-guarda/liberados")
SEGREDOS = os.environ.get("WOSO_GUARDA_SEGREDOS", "/etc/woso-guarda/segredos")
CF_ARQS = tuple(os.environ.get("WOSO_BANIDOR_CF", "/etc/woso-cloudflare/ips-v4.txt:/etc/woso-cloudflare/ips-v6.txt").split(":"))
JANELA = 600
EVENTOS_PHP = os.environ.get("WOSO_BANIDOR_EVENTOS")       # padrão: guarda.log no volume woso-logs do projeto
AUDITORIA = os.environ.get("WOSO_BANIDOR_AUDITORIA", "/var/log/woso-guarda/eventos.log")
MOTIVOS_NA_HORA = {"usuario_inexistente", "nome_proibido", "isca", "sem_papel"}
REDE_ADMIN_DIAS = 90                  # login de admin vindo de rede (IPv4 /24, IPv6 /48) não vista nesse prazo: e-mail
EVENTOS_OK = {"spam_limite", "login_falha", "login_ok", "logout", "plugin_ativado", "plugin_desativado", "atualizacao", "tema_trocado",
              "usuario_criado", "papel_trocado", "usuario_apagado", "perfil", "senha_redefinida", "2fa_ativado",
              "2fa_desligado", "2fa_emergencia_usado", "2fa_emergencia_novos", "2fa_painel_codigo_errado",
              "admin_sem_2fa", "erro_2fa", "turnstile_indisponivel", "painel_pedido", "painel_codigo_errado",
              "config_alterada", "admin_sem_2fa_liberado", "saida_fora_da_lista", "sessoes_encerradas",
              "cadastro_pendente", "cadastro_aprovado", "cadastro_recusado", "spam_apagado", "painel_liberado", "painel_travado",
              "config_importada"}
SENTINELA_ESTADO = os.environ.get("WOSO_SENTINELA_ESTADO", "/var/lib/woso-sentinela")
ROTACAO_PHP = int(os.environ.get("WOSO_BANIDOR_ROTACAO_PHP", str(5 * 1024 * 1024)))
N404_MIN = (10, 60, 360, 1440)
CONFIG_ARQ = os.environ.get("WOSO_BANIDOR_CONFIG", "/etc/woso-guarda/banidor.json")
SEGREDOS_CMD = os.environ.get("WOSO_GUARDA_SEGREDOS_CMD", "/usr/local/sbin/woso-guarda-segredos")
# Valores padrão (os do AIOS de hoje) e limites que nenhum pedido do painel ultrapassa.
PADRAO = {"login_tentativas": 3, "login_janela_min": 10, "login_ban_max_min": 120, "n404_limite": 20,
          "alerta_cada_bloqueio": False, "sal_semanal": True,
          # Painel 2.0 (regras do nginx, desligadas por padrão; robôs de busca nas faixas oficiais nunca são barrados):
          "regras_6g": False,          # consultas maliciosas conhecidas na URL (lista curta, inspirada no 6G)
          "post_sem_ua": False,        # POST sem User-Agent (robô simples; navegador sempre manda)
          "ua_bloqueados": []}         # trechos de User-Agent barrados (403), máximo 50
UA_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/+-]{2,39}")
MAX_UA = 50
# Um trecho de User-Agent que aparece num destes é largo demais: barraria navegador de gente ou robô de busca.
UA_PROTEGIDOS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 SamsungBrowser/26.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0 OPR/115.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot-Image/1.0; Google-InspectionTool/1.0; GoogleOther; AdsBot-Google; Mediapartners-Google; Storebot-Google; Google-Extended)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) Chrome/131.0.0.0 Safari/537.36 BingPreview msnbot adidxbot",
    "Mozilla/5.0 (compatible; Applebot/0.1; DuckDuckBot/1.1; YandexBot/3.0; +http://www.apple.com/go/applebot)",
    "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php) WhatsApp/2.23 Twitterbot/1.0 LinkedInBot/1.0 TelegramBot Slackbot-LinkExpanding",
)
REGRAS_ARQS = ("woso-flag-6g.geo", "woso-flag-postua.geo", "woso-ua.map")
R404_MAX = 100
FAIXAS = {"login_tentativas": (3, 10), "login_janela_min": (5, 60), "login_ban_max_min": (30, 1440),
          "n404_limite": (10, 100)}
EVENTO_SPAM_MIN = 1440                                # IP com spam de comentário acima do limite do painel: 24 h
MAX_LIBERADOS = 20
MAX_PEDIDOS_RODADA = 20
CFG = dict(PADRAO)
N404_PERMANENTE = (5, 7 * 86400, 30 * 1440)          # 5 bans em 7 dias: 30 dias
MANUAL_MIN = 30 * 1440
AIOS_DIAS = 90
FREIO = 300
ESTATICO_RE = re.compile(r"\.(?:avifs?|bmp|css|cur|eot|gif|ico|jpe?g|js|map|mp4|otf|png|svgz?|ttf|webm|webp|woff2?)$", re.I)
LINHA_RE = re.compile(
    r'^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) (?P<ip>[0-9A-Fa-f:.]{3,45}) - \S+ \[[^\]]*\] '
    r'"(?P<met>[A-Z]{3,10}) (?P<uri>\S{1,4096})(?: [^"]*)?" (?P<st>\d{3}) \S+ "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)"')
GOOGLE_DNS = (".googlebot.com", ".google.com", ".gae.googleusercontent.com")   # documentados pelo Google
ROBOS_ARQ = os.environ.get("WOSO_BANIDOR_ROBOS_ARQ", os.path.join(ESTADO, "robos-faixas.json"))
ROBOS_GEO = "woso-robos.geo"
ROBOS_URLS = [u for u in os.environ.get("WOSO_BANIDOR_ROBOS_URLS", " ".join((
    "google=https://developers.google.com/static/search/apis/ipranges/googlebot.json",
    "google=https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
    "google=https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json",
    "google=https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json",
    "bing=https://www.bing.com/toolbox/bingbot.json"))).split() if "=" in u]
ROBOS_MIN = {"google": int(os.environ.get("WOSO_BANIDOR_ROBOS_MIN_GOOGLE", "50")), "bing": int(os.environ.get("WOSO_BANIDOR_ROBOS_MIN_BING", "5"))}
ROBOS = {  # UA contém -> sufixos aceitos no DNS reverso (confirmado pelo DNS direto)
    "googlebot": GOOGLE_DNS,
    "google-inspectiontool": (".googlebot.com", ".google.com"),
    "bingbot": (".search.msn.com",),
    "applebot": (".applebot.apple.com",),
    "duckduckbot": (".duckduckgo.com",),
    "yandexbot": (".yandex.ru", ".yandex.net", ".yandex.com"),
    "bingpreview": (".search.msn.com",), "msnbot": (".search.msn.com",), "adidxbot": (".search.msn.com",),
    # por último: qualquer robô do Google (AdsBot-Google, GoogleOther, Storebot-Google, Mediapartners-Google...)
    "google": GOOGLE_DNS,
}
SEM_CONTAR_RE = re.compile(r"^/\.well-known/")           # consultas automáticas de navegador e de serviços (não é varredura)


def agora():
    return int(time.time())


def log(msg):
    try:
        subprocess.run(["logger", "-t", "woso-banidor", "--", msg], check=False, timeout=10)
    except Exception:
        pass
    if not os.environ.get("INVOCATION_ID"):
        print(msg, file=sys.stderr)


def ler_estado():
    try:
        with open(os.path.join(ESTADO, "estado.json"), encoding="utf-8") as f:
            e = json.load(f)
    except (FileNotFoundError, ValueError):
        e = {}
    for k, padrao in (("bans", {}), ("falhas", {}), ("n404", {}), ("historico", {}), ("sucesso", {}), ("dns", {}),
                      ("ultimo", ""), ("avisos", {}), ("php", {}),
                      ("pedidos_pos", {}), ("pedidos_res", []), ("sal_girado", 0), ("aviso_bloqueio", 0),
                      ("redes_admin", {}), ("r404", [])):
        e.setdefault(k, padrao)
    return e


def gravar(caminho, texto, modo=0o600):
    tmp = caminho + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo), "w", encoding="utf-8") as f:
        f.write(texto)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, caminho)


def gravar_estado(e):
    os.makedirs(ESTADO, mode=0o700, exist_ok=True)
    gravar(os.path.join(ESTADO, "estado.json"), json.dumps(e, ensure_ascii=False, separators=(",", ":")))


def ip_valido(texto):
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


def redes_de(linhas):
    redes = []
    for l in linhas:
        l = l.split("#", 1)[0].strip()
        if not l:
            continue
        try:
            redes.append(ipaddress.ip_network(l, strict=False))
        except ValueError:
            log(f"liberados/faixas: linha ignorada ({l[:60]})")
    return redes


def ler_linhas(caminho):
    try:
        with open(caminho, encoding="utf-8") as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


def ips_do_servidor():
    if os.environ.get("WOSO_BANIDOR_SEM_NGINX"):
        return []
    try:
        r = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=10, check=False)
        return redes_de(r.stdout.split())
    except Exception:
        return []


class Protegidos:
    def __init__(self, estado):
        self.liberados = redes_de(ler_linhas(LIBERADOS_ARQ))
        self.cf = redes_de(sum((ler_linhas(a) for a in CF_ARQS), []))
        self.servidor = ips_do_servidor()
        self.estado = estado
        self.robos = faixas_robos()

    def motivo(self, ip, por_404, ua=""):
        a = ip_valido(ip)
        if a is None:
            return "IP inválido"
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
            return "rede privada"
        for nome, redes in (("liberado", self.liberados), ("servidor", self.servidor), ("Cloudflare", self.cf),
                            ("robô de busca (faixa oficial do Google ou do Bing)", self.robos)):
            if any(a.version == r.version and a in r for r in redes):
                return nome
        if por_404:
            if agora() - self.estado["sucesso"].get(ip, 0) < 86400:
                return "login bem-sucedido nas últimas 24 h"
            if robo_verificado(ip, ua, self.estado):
                return "robô de busca verificado"
        return None


def faixas_robos():
    try:
        with open(ROBOS_ARQ, encoding="utf-8") as f:
            return redes_de(json.load(f).get("redes", []))
    except (OSError, ValueError):
        return []


def atualizar_faixas_robos(estado):
    """Uma vez por dia baixa as faixas oficiais. Cada fonte só substitui a anterior se vier válida e com tamanho
    plausível; faixa larga demais é recusada (lista envenenada não vira passe livre)."""
    try:
        with open(ROBOS_ARQ, encoding="utf-8") as f:
            atual = json.load(f)
    except (OSError, ValueError):
        atual = {"t": 0, "por_fonte": {}}
    if agora() - atual.get("t", 0) < 86400 and atual.get("por_fonte"):
        return
    import urllib.request
    por_fonte = dict(atual.get("por_fonte", {}))
    novas = {}
    for item in ROBOS_URLS:
        fonte, url = item.split("=", 1)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "woso-banidor"}), timeout=15) as r:
                dado = json.loads(r.read(4 * 1024 * 1024).decode("utf-8"))
            for p in dado["prefixes"]:
                n = ipaddress.ip_network(p.get("ipv4Prefix") or p.get("ipv6Prefix"), strict=False)
                if n.is_private or (n.version == 4 and n.prefixlen < 16) or (n.version == 6 and n.prefixlen < 32):
                    raise ValueError(f"faixa recusada: {n}")
                novas.setdefault(fonte, set()).add(str(n))
        except Exception as e:  # noqa: BLE001
            log(f"faixas de robôs: {url.rsplit('/', 1)[-1]} não atualizada ({str(e)[:80]}); fica a anterior")
            novas.setdefault(fonte, set())
            novas[fonte] |= {"FALHA"}
    for fonte, redes in novas.items():
        if "FALHA" in redes or len(redes) < ROBOS_MIN.get(fonte, 1):
            if "FALHA" not in redes:
                log(f"faixas de robôs: {fonte} veio com {len(redes)} faixas (mínimo {ROBOS_MIN.get(fonte, 1)}); fica a anterior")
            continue
        por_fonte[fonte] = sorted(redes)
    todas = sorted({r for v in por_fonte.values() for r in v})
    if not todas:
        alerta(estado, "robos", "AVISO banidor: sem as faixas oficiais do Google e do Bing",
               "O quê: não foi possível baixar as faixas de IP dos robôs de busca; a proteção fica só no DNS reverso\n"
               "O que fazer: journalctl -t woso-banidor | grep faixas\n", intervalo=86400)
        return
    os.makedirs(os.path.dirname(ROBOS_ARQ), mode=0o700, exist_ok=True)
    gravar(ROBOS_ARQ, json.dumps({"t": agora(), "por_fonte": por_fonte, "redes": todas}))
    log(f"faixas de robôs atualizadas: {', '.join(f'{k} {len(v)}' for k, v in por_fonte.items())}")


def tirar_bans_de_robos(estado, robos):
    tirados = []
    for ip in list(estado["bans"]):
        a = ip_valido(ip)
        if a is not None and any(a.version == r.version and a in r for r in robos):
            estado["bans"].pop(ip)
            tirados.append(ip)
    if tirados:
        log(f"ban removido de IP em faixa oficial de robô de busca: {', '.join(tirados[:10])}")
    return tirados


def robo_verificado(ip, ua, estado):
    ua = ua.lower()
    sufixos = next((s for nome, s in ROBOS.items() if nome in ua), None)
    if not sufixos:
        return False
    cache = estado["dns"].get(ip)
    if cache and agora() - cache[1] < 86400:
        return cache[0]
    ok = False
    try:
        falso = os.environ.get("WOSO_BANIDOR_DNS")
        if falso:
            nome = json.loads(falso).get(ip, "")
            diretos = [ip] if nome else []
        else:
            socket.setdefaulttimeout(3)
            nome = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
            diretos = [x[4][0] for x in socket.getaddrinfo(nome, None)]
        ok = bool(nome) and nome.endswith(sufixos) and ip in diretos
    except Exception:
        ok = False
    estado["dns"][ip] = [ok, agora()]
    return ok


def slug():
    for l in ler_linhas(SEGREDOS):
        if l.startswith("SLUG=") and re.fullmatch(r"[a-z0-9][a-z0-9-]{7,63}", l[5:]):
            return "/" + l[5:]
    return None


def nginx_ctr():
    projeto = os.environ.get("PROJETO", "")
    r = subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={projeto}",
                        "--filter", "label=com.docker.compose.service=nginx"],
                       capture_output=True, text=True, timeout=30, check=False)
    ids = r.stdout.split()
    if not ids:
        raise RuntimeError("container do nginx não encontrado")
    return ids[0]


def linhas_novas(estado):
    falso = os.environ.get("WOSO_BANIDOR_LOG")
    if falso:
        texto = open(falso, encoding="utf-8", errors="replace").read()
    else:
        desde = estado["ultimo"] or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(agora() - 120))
        r = subprocess.run(["docker", "logs", "--timestamps", "--since", desde, nginx_ctr()],
                           capture_output=True, timeout=60, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"docker logs falhou: {r.stderr.decode(errors='replace')[:200]}")
        texto = r.stdout.decode("utf-8", "replace")      # stderr (log de erro do nginx) fica de fora
    ultimo = estado["ultimo"]
    for linha in texto.splitlines():
        m = LINHA_RE.match(linha)
        if not m or m["ts"] <= ultimo:              # RFC3339 com Z: comparação de texto = ordem do tempo
            continue
        yield m
        estado["ultimo"] = max(estado["ultimo"], m["ts"])


def ts_epoch(ts):
    return calendar.timegm(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S"))


def nivel_e_minutos(estado, ip, tipo, ts):
    hist = [h for h in estado["historico"].get(ip, []) if ts - h[0] < 7 * 86400]
    estado["historico"][ip] = hist
    do_tipo = [h for h in hist if h[1] == tipo]
    if tipo == "login":
        n = sum(1 for h in do_tipo if ts - h[0] < 86400)
        return min(10 * (2 ** min(n, 10)), CFG["login_ban_max_min"])
    if len(do_tipo) + 1 >= N404_PERMANENTE[0]:
        return N404_PERMANENTE[2]
    n = sum(1 for h in do_tipo if ts - h[0] < 86400)
    return N404_MIN[min(n, len(N404_MIN) - 1)]


def banir(estado, ip, minutos, motivo, tipo, ts):
    ate = max(ts, agora()) + minutos * 60          # evento lido com atraso ainda cumpre o ban inteiro a partir de agora
    atual = estado["bans"].get(ip)
    if atual and atual["ate"] >= ate:
        return False
    estado["bans"][ip] = {"ate": ate, "motivo": motivo[:120], "tipo": tipo, "desde": max(ts, agora())}
    estado["historico"].setdefault(ip, []).append([ts, tipo])
    return True


def processar(estado, prot):
    rota_slug = slug()
    novos, ignorados = [], {}
    for m in linhas_novas(estado):
        ip, met, st, ua = m["ip"], m["met"], m["st"], m["ua"]
        caminho = m["uri"].split("?", 1)[0]
        ts = ts_epoch(m["ts"])
        login = met == "POST" and (caminho.lower() == "/wp-login.php" or
                                   (rota_slug and caminho.rstrip("/") == rota_slug))
        if login and st in ("301", "302", "303"):
            # Não prova login: o AIOS responde 302 a quem está bloqueado e, no modo guarda, o nginx responde 302 a
            # todo POST no endereço secreto. Sucesso vem só do evento login_ok do mu-plugin (eventos_php, lido antes).
            continue
        if ip in estado["bans"] and estado["bans"][ip]["ate"] > ts:
            continue                                  # já banido (a linha é de antes do reload)
        if login and st in ("200", "403"):
            janela_login = CFG["login_janela_min"] * 60
            ult_ok = estado["sucesso"].get(ip, 0)         # falhas anteriores ao último login certo não contam
            if ts <= ult_ok:
                continue
            lista = [t for t in estado["falhas"].get(ip, []) if ts - t < janela_login and t > ult_ok] + [ts]
            estado["falhas"][ip] = lista[-20:]
            if len(lista) >= CFG["login_tentativas"]:
                mot = prot.motivo(ip, False)
                if mot:
                    ignorados[ip] = mot
                    continue
                minutos = nivel_e_minutos(estado, ip, "login", ts)
                if banir(estado, ip, minutos, f"{len(lista)} falhas de login em {CFG['login_janela_min']} min", "login", ts):
                    novos.append((ip, minutos, "login"))
                estado["falhas"].pop(ip, None)
            continue
        if st in ("404", "403") and not ESTATICO_RE.search(caminho) and not SEM_CONTAR_RE.match(caminho):
            estado["r404"] = (estado["r404"] + [[ts, ip, st, re.sub(r"[^\x21-\x7e]", "", m["uri"])[:150]]])[-R404_MAX:]
            lista = [t for t in estado["n404"].get(ip, []) if ts - t < JANELA] + [ts]
            estado["n404"][ip] = lista[-(CFG["n404_limite"] + 5):]
            if len(lista) >= CFG["n404_limite"]:
                mot = prot.motivo(ip, True, ua)
                if mot:
                    ignorados[ip] = mot
                    estado["n404"].pop(ip, None)
                    continue
                minutos = nivel_e_minutos(estado, ip, "404", ts)
                if banir(estado, ip, minutos, f"{len(lista)} respostas 404/403 em 10 min", "404", ts):
                    novos.append((ip, minutos, "404"))
                estado["n404"].pop(ip, None)
    return novos, ignorados


def caminho_eventos():
    if EVENTOS_PHP:
        return EVENTOS_PHP
    r = subprocess.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", os.environ.get("PROJETO", "") + "_woso-logs"],
                       capture_output=True, text=True, timeout=30, check=False)
    return os.path.join(r.stdout.strip(), "guarda.log") if r.returncode == 0 and r.stdout.strip() else ""


def anexar_auditoria(linhas):
    if not linhas:
        return
    d = os.path.dirname(AUDITORIA)
    os.makedirs(d, mode=0o750, exist_ok=True)
    try:
        if os.path.getsize(AUDITORIA) > 20 * 1024 * 1024:
            for i in range(4, 0, -1):
                if os.path.exists(f"{AUDITORIA}.{i}"):
                    os.replace(f"{AUDITORIA}.{i}", f"{AUDITORIA}.{i + 1}")
            os.replace(AUDITORIA, f"{AUDITORIA}.1")
    except FileNotFoundError:
        pass
    fd = os.open(AUDITORIA, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.writelines(l + "\n" for l in linhas)


def eventos_php(estado, prot):
    """Lê do ponto onde parou (inode + posição) as linhas novas do guarda.log, que o PHP escreve (www-data: conteúdo
    não confiável, cada linha é validada). Grande demais: o host renomeia e recria vazio (dono www-data)."""
    arq = caminho_eventos()
    if not arq:
        return []
    try:
        fd = os.open(arq, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    novos, auditoria, avisos_painel = [], [], []
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return []
        pos = estado["php"].get("pos", 0) if estado["php"].get("ino") == st.st_ino else 0
        if pos > st.st_size:
            pos = 0
        f.seek(pos)
        dados = f.read(min(st.st_size - pos, 8 * 1024 * 1024))
        fim = dados.rfind(b"\n") + 1                     # só linhas completas
        estado["php"] = {"ino": st.st_ino, "pos": pos + fim}
    for bruta in dados[:fim].splitlines():
        if len(bruta) > 2000:
            continue
        try:
            e = json.loads(bruta.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(e, dict) or e.get("ev") not in EVENTOS_OK or not isinstance(e.get("t"), int):
            continue
        ip = str(e.get("ip", ""))
        if ip and ip_valido(ip) is None:
            continue
        auditoria.append(json.dumps(e, ensure_ascii=False, separators=(",", ":")))
        if e["ev"] == "config_alterada":
            campo, de, para = texto_limpo(e.get("campo", ""), 30), e.get("de"), e.get("para")
            afrouxa = (e.get("afrouxa") in (1, True)
                       or (campo == "sessao_horas" and isinstance(de, int) and isinstance(para, int) and para > de))
            de, para = texto_limpo(de, 80), texto_limpo(para, 80)
            avisos_painel.append((afrouxa, f"configuração alterada no painel: {campo} {de} -> {para} (usuário {e.get('uid')}, IP {ip})"))
        if e["ev"] == "painel_codigo_errado":
            avisos_painel.append((True, f"código 2FA errado no painel (usuário {e.get('uid')}, IP {ip}): alguém com sessão de admin tentando"))
        if e["ev"] == "login_ok" and ip and "administrator" in str(e.get("papel", "")):
            rede = str(ipaddress.ip_network(ip + ("/24" if ":" not in ip else "/48"), strict=False))
            vistas = estado["redes_admin"]
            nova = rede not in vistas or e["t"] - vistas[rede] > REDE_ADMIN_DIAS * 86400
            if nova and vistas:                       # a primeira rede de todas vira a referência, sem alerta
                avisos_painel.append((True, f"login de ADMINISTRADOR (usuário {e.get('uid')}) de uma rede nunca vista "
                                            f"nos últimos {REDE_ADMIN_DIAS} dias: {ip} ({rede})"))
            vistas[rede] = max(vistas.get(rede, 0), e["t"])
        if e["ev"] == "admin_sem_2fa_liberado":
            avisos_painel.append((True, f"login de admin sem 2FA liberado por 30 min no servidor (usuário {e.get('uid')})"))
        if e["ev"] == "login_ok" and ip:
            estado["sucesso"][ip] = max(estado["sucesso"].get(ip, 0), min(e["t"], agora()))
            estado["falhas"].pop(ip, None)
        if e["ev"] == "spam_limite":
            # O PHP avisa: um IP passou do limite de comentários marcados como spam (opção do painel). O alvo é o IP
            # de quem comentou, não o de quem marcou; protegido (liberado, robô, Cloudflare, servidor) nunca é banido.
            alvo = str(e.get("alvo", ""))
            if ip_valido(alvo) is not None and not prot.motivo(alvo, False) and not (
                    alvo in estado["bans"] and estado["bans"][alvo]["ate"] > agora()):
                if banir(estado, alvo, EVENTO_SPAM_MIN, f"spam em comentários ({texto_limpo(e.get('n', ''), 5)})", "spam", min(e["t"], agora())):
                    novos.append((alvo, EVENTO_SPAM_MIN, "spam"))
            continue
        if e["ev"] == "login_falha" and e.get("motivo") in MOTIVOS_NA_HORA and ip:
            ts = min(e["t"], agora())
            if ip in estado["bans"] and estado["bans"][ip]["ate"] > ts:
                continue
            if prot.motivo(ip, False):
                continue
            minutos = nivel_e_minutos(estado, ip, "login", ts)
            if banir(estado, ip, minutos, f"login: {e['motivo']}", "login", ts):
                novos.append((ip, minutos, "login:" + e["motivo"]))
    anexar_auditoria(auditoria)
    if avisos_painel:
        grave = any(a for a, _ in avisos_painel)
        corpo = ("O quê: mudança, tentativa ou login que merece atenção no site\n"
                 "O que fazer: se não foi você, trocar a senha do admin, desligar as sessões e avisar o responsável técnico\n"
                 "--- log ---\n" + "\n".join(t[:300] for _, t in avisos_painel[:10]) + "\n")
        enviar_alerta("AVISO Segurança: " + ("atenção" if grave else "configuração alterada"), corpo,
                      "root" if grave else "tecnico")
    if estado["php"]["pos"] >= ROTACAO_PHP and not os.environ.get("WOSO_BANIDOR_SEM_ROTACAO"):
        try:
            os.replace(arq, arq + ".lido")
            fd = os.open(arq, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
            os.fchown(fd, 33, 33)
            os.close(fd)
            with open(arq + ".lido", "rb") as f:          # o que entrou entre a leitura e a troca de nome
                f.seek(estado["php"]["pos"])
                resto = f.read(1024 * 1024)
            estado["php"] = {"ino": os.stat(arq).st_ino, "pos": 0}
            if resto.strip():
                with open(arq, "ab") as f:
                    f.write(resto)
            os.unlink(arq + ".lido")
        except OSError as e:
            log(f"rotação do guarda.log falhou: {e}")
    return novos


def carregar_config():
    try:
        with open(CONFIG_ARQ, encoding="utf-8") as f:
            lido = json.load(f)
    except (OSError, ValueError):
        lido = {}
    for k, v in PADRAO.items():
        x = lido.get(k, v)
        if k in FAIXAS:
            lo, hi = FAIXAS[k]
            x = int(x) if isinstance(x, (int, float)) and not isinstance(x, bool) else v
            x = min(max(x, lo), hi)
        elif k == "ua_bloqueados":
            x = [u for u in x if ua_valido(u)[0]][:MAX_UA] if isinstance(x, list) else []
        else:
            x = bool(x) if isinstance(x, bool) else v
        CFG[k] = x


def ua_valido(texto):
    """(trecho limpo, None) ou (None, motivo). Só letras, números e . _ / + - e espaço; nunca algo que barraria um
    navegador comum ou um robô de busca (o nginx também nunca barra as faixas oficiais do Google e do Bing)."""
    t = str(texto).strip() if isinstance(texto, str) else ""
    if not UA_RE.fullmatch(t):
        return None, "use de 3 a 40 letras, números, espaço ou . _ / + -"
    if any(t.lower() in x.lower() for x in UA_PROTEGIDOS):
        return None, "trecho comum demais: barraria navegadores ou robôs de busca"
    return t, None


def gravar_config():
    d = os.path.dirname(CONFIG_ARQ)
    os.makedirs(d, mode=0o700, exist_ok=True)
    gravar(CONFIG_ARQ, json.dumps(CFG, ensure_ascii=False, indent=1))


def liberados_linhas():
    return [l for l in ler_linhas(LIBERADOS_ARQ) if l.split("#", 1)[0].strip()]


def rede_liberavel(texto):
    try:
        n = ipaddress.ip_network(texto.strip(), strict=False)
    except ValueError:
        return None, "endereço inválido"
    if n.is_private or n.is_loopback or n.is_link_local or n.is_multicast or n.is_reserved:
        return None, "rede privada ou reservada"
    if (n.version == 4 and n.prefixlen < 24) or (n.version == 6 and n.prefixlen < 48):
        return None, "faixa grande demais (máximo /24 no IPv4 e /48 no IPv6)"
    return n, None


def texto_limpo(x, n=60):
    return re.sub(r"[^\w .,:/()@-]", "", str(x), flags=re.UNICODE)[:n]


def aplicar_pedido(estado, prot, p):
    """Valida e aplica um pedido do painel. Devolve (status, resumo, sensivel)."""
    tipo, d = p.get("tipo"), p.get("dados") if isinstance(p.get("dados"), dict) else {}
    if tipo == "banir":
        ip = str(d.get("ip", "")).strip()
        horas = d.get("horas", 24)
        if ip_valido(ip) is None:
            return "recusado", f"banir {texto_limpo(ip)}: IP inválido", False
        if not isinstance(horas, int) or not 1 <= horas <= 720:
            return "recusado", "banir: horas fora de 1 a 720", False
        mot = prot.motivo(ip, False)
        if mot:
            return "recusado", f"banir {ip}: protegido ({mot})", False
        banir(estado, ip, horas * 60, "manual (painel)", "manual", agora())
        return "aplicado", f"banir {ip} por {horas} h", False
    if tipo == "desbanir":
        ips = d.get("ips") if isinstance(d.get("ips"), list) else [d.get("ip", "")]
        feitos = []
        for ip in [str(x).strip() for x in ips][:50]:
            if ip_valido(ip) is not None and estado["bans"].pop(ip, None) is not None:
                estado["falhas"].pop(ip, None)
                estado["n404"].pop(ip, None)
                feitos.append(ip)
        if not feitos:
            return "recusado", "desbanir: nenhum dos IPs estava bloqueado", False
        return "aplicado", "desbanir " + ", ".join(feitos), True
    if tipo == "liberar":
        n, erro = rede_liberavel(str(d.get("rede", "")))
        if erro:
            return "recusado", f"liberar {texto_limpo(d.get('rede', ''))}: {erro}", False
        linhas = liberados_linhas()
        if any(l.split("#", 1)[0].strip() == str(n) for l in linhas):
            return "recusado", f"liberar {n}: já está liberado", False
        if len(linhas) >= MAX_LIBERADOS:
            return "recusado", f"liberar {n}: limite de {MAX_LIBERADOS} liberados", False
        nota = texto_limpo(d.get("nota", ""))
        todas = ler_linhas(LIBERADOS_ARQ) + [f"{n}  # {nota} (painel, {time.strftime('%Y-%m-%d')})"]
        os.makedirs(os.path.dirname(LIBERADOS_ARQ), mode=0o700, exist_ok=True)
        gravar(LIBERADOS_ARQ, "\n".join(todas) + "\n")
        for ip in list(estado["bans"]):
            a = ip_valido(ip)
            if a is not None and a.version == n.version and a in n:
                estado["bans"].pop(ip)
        return "aplicado", f"liberar {n}" + (f" ({nota})" if nota else ""), True
    if tipo == "remover_liberado":
        alvo = str(d.get("rede", "")).strip()
        antes = ler_linhas(LIBERADOS_ARQ)
        depois = [l for l in antes if l.split("#", 1)[0].strip() != alvo]
        if len(depois) == len(antes):
            return "recusado", f"remover liberado {texto_limpo(alvo)}: não estava na lista", False
        gravar(LIBERADOS_ARQ, "\n".join(depois) + "\n")
        return "aplicado", f"remover liberado {alvo}", False
    if tipo == "limites":
        mudou = []
        for k, (lo, hi) in FAIXAS.items():
            if k in d:
                v = d[k]
                if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                    return "recusado", f"limites: {k} fora de {lo} a {hi}", False
                if v != CFG[k]:
                    mudou.append(f"{k} {CFG[k]} -> {v}")
                    CFG[k] = v
        if not mudou:
            return "recusado", "limites: nada mudou", False
        gravar_config()
        return "aplicado", "limites: " + "; ".join(mudou), True
    if tipo == "alertas":
        mudou = []
        for k in ("alerta_cada_bloqueio", "sal_semanal"):
            if k in d and isinstance(d[k], bool) and d[k] != CFG[k]:
                mudou.append(f"{k} {'ligado' if d[k] else 'desligado'}")
                CFG[k] = d[k]
        if not mudou:
            return "recusado", "alertas: nada mudou", False
        gravar_config()
        return "aplicado", "alertas: " + "; ".join(mudou), True
    if tipo == "regras":
        mudou, afrouxou = [], False
        for k in ("regras_6g", "post_sem_ua"):
            if k in d:
                if not isinstance(d[k], bool):
                    return "recusado", f"regras: {k} inválido", False
                if d[k] != CFG[k]:
                    mudou.append(f"{k} {'ligado' if d[k] else 'desligado'}")
                    afrouxou = afrouxou or not d[k]
                    CFG[k] = d[k]
        if "ua_bloqueados" in d:
            lista = d["ua_bloqueados"]
            if not isinstance(lista, list) or len(lista) > MAX_UA:
                return "recusado", f"regras: lista de User-Agents inválida (máximo {MAX_UA})", False
            novos = []
            for u in lista:
                t, erro = ua_valido(u)
                if erro:
                    return "recusado", f"regras: User-Agent {texto_limpo(u, 40)!r}: {erro}", False
                if t.lower() not in [x.lower() for x in novos]:
                    novos.append(t)
            if novos != CFG["ua_bloqueados"]:
                saiu = [x for x in CFG["ua_bloqueados"] if x not in novos]
                entrou = [x for x in novos if x not in CFG["ua_bloqueados"]]
                mudou.append("User-Agents" + (f" +{', '.join(entrou)}" if entrou else "") + (f" -{', '.join(saiu)}" if saiu else ""))
                afrouxou = afrouxou or bool(saiu)
                CFG["ua_bloqueados"] = novos
        if not mudou:
            return "recusado", "regras: nada mudou", False
        gravar_config()
        return "aplicado", "regras do nginx: " + "; ".join(mudou), afrouxou
    if tipo == "novo_portao":
        ok, msg = novo_portao()
        return ("aplicado" if ok else "recusado"), "trocar o cookie do portão do login" + ("" if ok else f": {msg}"), False
    if tipo == "conferir_agora":
        if os.environ.get("WOSO_BANIDOR_SEM_NGINX"):
            return "aplicado", "conferir arquivos e banco agora", False
        r = subprocess.run(["systemctl", "start", "--no-block", "woso-sentinela.service"], capture_output=True,
                           text=True, timeout=30, check=False)
        return ("aplicado" if r.returncode == 0 else "recusado"), "conferir arquivos e banco agora" + (
            "" if r.returncode == 0 else f": {(r.stderr or '').strip()[-120:]}"), False
    if tipo == "girar_sal":
        ok, msg = girar_sal(estado)
        return ("aplicado" if ok else "recusado"), "trocar o sufixo dos salts agora" + ("" if ok else f": {msg}"), False
    return "recusado", f"tipo de pedido desconhecido ({texto_limpo(tipo, 30)})", False


def girar_sal(estado):
    if os.environ.get("WOSO_BANIDOR_SEM_NGINX"):
        estado["sal_girado"] = agora()
        return True, ""
    try:
        r = subprocess.run([SEGREDOS_CMD, "--novo-sal"], capture_output=True, text=True, timeout=120, check=False)
    except OSError as e:
        return False, str(e)[:100]
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[-150:]
    estado["sal_girado"] = agora()
    log("sufixo dos salts trocado (sessões derrubadas)")
    return True, ""


def novo_portao():
    """Troca o valor do cookie do portão (quem tem o cookie antigo volta pelo endereço secreto) e recarrega o nginx."""
    if os.environ.get("WOSO_BANIDOR_SEM_NGINX"):
        return True, ""
    try:
        r = subprocess.run([SEGREDOS_CMD, "--novo-portao"], capture_output=True, text=True, timeout=120, check=False)
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip()[-150:]
        ctr = nginx_ctr()
        t = subprocess.run(["docker", "exec", ctr, "nginx", "-t", "-q"], capture_output=True, text=True, timeout=60, check=False)
        if t.returncode != 0:
            return False, "nginx -t recusou: " + t.stderr.strip()[-120:]
        subprocess.run(["docker", "exec", ctr, "nginx", "-s", "reload"], capture_output=True, timeout=60, check=True)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        return False, str(e)[:120]
    log("cookie do portão trocado pelo painel")
    return True, ""


def modo_login():
    try:
        with open(os.path.join(SAIDA, "woso-guarda-modo.map"), encoding="utf-8") as f:
            return "guarda" if any(l.strip() == "1 1;" for l in f) else "aios"
    except OSError:
        return "aios"


def segredo_publico(chave):
    for l in ler_linhas(SEGREDOS):
        if l.startswith(chave + "="):
            return l.split("=", 1)[1].strip()
    return ""


def caminho_pedidos():
    arq = caminho_eventos()
    return os.path.join(os.path.dirname(arq), "guarda-pedidos.log") if arq else ""


def processar_pedidos(estado, prot):
    arq = caminho_pedidos()
    if not arq:
        return []
    if not os.path.lexists(arq) and not os.environ.get("WOSO_BANIDOR_SEM_ROTACAO"):
        try:                                          # a fila é criada pelo host (a pasta é do root), dona www-data
            fd = os.open(arq, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
            os.fchown(fd, 33, 33)
            os.close(fd)
        except OSError as e:
            log(f"fila de pedidos não criada: {e}")
    if os.path.getsize(arq) > 1024 * 1024 and estado["pedidos_pos"].get("pos", 0) >= os.path.getsize(arq):
        try:                                          # já lida inteira e grande: recomeça vazia
            os.truncate(arq, 0)
            estado["pedidos_pos"] = {}
        except OSError:
            pass
    try:
        fd = os.open(arq, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return []
        pos = estado["pedidos_pos"].get("pos", 0) if estado["pedidos_pos"].get("ino") == st.st_ino else 0
        if pos > st.st_size:
            pos = 0
        f.seek(pos)
        dados = f.read(min(st.st_size - pos, 256 * 1024))
    fim = dados.rfind(b"\n") + 1
    feitos, lidos = [], 0
    for bruta in dados[:fim].splitlines(keepends=True):
        if len(feitos) >= MAX_PEDIDOS_RODADA:
            break
        lidos += len(bruta)
        try:
            p = json.loads(bruta.decode("utf-8")) if len(bruta) <= 4000 else None
        except (ValueError, UnicodeDecodeError):
            p = None
        if not isinstance(p, dict) or not re.fullmatch(r"[0-9a-f]{16}", str(p.get("id", ""))):
            continue
        if any(r["id"] == p["id"] for r in estado["pedidos_res"]):
            continue                                  # pedido repetido: já tratado
        status, resumo, sensivel = aplicar_pedido(estado, prot, p)
        uid = p.get("uid") if isinstance(p.get("uid"), int) else 0
        quem = f"usuário {uid}, IP {p.get('ip') if ip_valido(str(p.get('ip', ''))) else '?'}"
        res = {"id": p["id"], "pedido": p.get("t", 0) if isinstance(p.get("t"), int) else 0, "quando": agora(),
               "status": status, "resumo": resumo, "quem": quem, "sensivel": sensivel}
        estado["pedidos_res"] = ([res] + estado["pedidos_res"])[:40]
        feitos.append(res)
        log(f"pedido do painel {status}: {resumo} ({quem})")
    estado["pedidos_pos"] = {"ino": st.st_ino, "pos": pos + lidos}
    if feitos:
        sens = any(r["sensivel"] and r["status"] == "aplicado" for r in feitos)
        linhas = [f"{r['status'].upper()}: {r['resumo']} ({r['quem']})" for r in feitos]
        corpo = (f"O quê: {len(feitos)} pedido(s) do painel Segurança tratados no servidor\n"
                 f"O que fazer: se não foi você, trocar a senha do admin e avisar o responsável técnico já\n"
                 "--- log ---\n" + "\n".join(l[:300] for l in linhas[:10]) + "\n")
        assunto = ("AVISO painel Segurança: proteção afrouxada pelo painel" if sens else "INFO painel Segurança: mudança aplicada")
        enviar_alerta(assunto, corpo, "root" if sens else "tecnico")
    return feitos


def enviar_alerta(assunto, corpo, para):
    cmd = ["woso-enviar-alerta"] + (["-p", para] if para != "root" else []) + [assunto]
    try:
        subprocess.run(cmd, input=corpo, text=True, timeout=60, check=False,
                       env=dict(os.environ, WOSO_ALERTA_ORIGEM="woso-banidor"))
    except Exception as e:  # noqa: BLE001
        log(f"envio falhou: {e}")


def rotinas(estado, novos):
    """E-mail a cada bloqueio (opcional, no máximo 1 a cada 10 min) e troca semanal do sufixo dos salts."""
    t = agora()
    if CFG["alerta_cada_bloqueio"] and novos and t - estado["aviso_bloqueio"] >= 600:
        corpo = (f"O quê: {len(novos)} IP(s) bloqueado(s) agora\nO que fazer: nada; detalhes no painel Segurança\n"
                 "--- log ---\n" + "\n".join(f"{ip}: {tipo}, {m} min" for ip, m, tipo in novos[:10]) + "\n")
        enviar_alerta(f"INFO bloqueio: {len(novos)} IP(s)", corpo, "tecnico")
        estado["aviso_bloqueio"] = t
    if not estado["sal_girado"]:
        estado["sal_girado"] = t                      # primeira vez: conta a semana a partir de agora
    elif (CFG["sal_semanal"] and t - estado["sal_girado"] >= 7 * 86400
          and (time.localtime(t).tm_hour in (3, 4) or os.environ.get("WOSO_BANIDOR_SAL_QUALQUER_HORA"))):
        # Só entre 03:00 e 05:00 (hora do servidor): a troca derruba todas as sessões, inclusive a de quem edita.
        ok, msg = girar_sal(estado)
        if not ok:
            log(f"troca semanal do sal falhou: {msg}")
            estado["sal_girado"] = t - 6 * 86400      # tenta de novo em 1 dia


def robos_resumo():
    try:
        with open(ROBOS_ARQ, encoding="utf-8") as f:
            d = json.load(f)
        return {"atualizado": d.get("t", 0), "faixas": {k: len(v) for k, v in d.get("por_fonte", {}).items()}}
    except (OSError, ValueError):
        return {"atualizado": 0, "faixas": {}}


def exportar_painel(estado):
    """Resumo para o painel do admin, no volume woso-logs (pasta do root): só leitura para o PHP."""
    arq = caminho_eventos()
    if not arq:
        return
    destino = os.path.join(os.path.dirname(arq), "guarda-estado.json")
    def ler(nome, padrao):
        try:
            with open(os.path.join(SENTINELA_ESTADO, nome), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return padrao
    achados = ler("achados.json", {})
    t = agora()
    bans = sorted(((ip, b) for ip, b in estado["bans"].items() if b["ate"] > t), key=lambda x: -x[1].get("desde", 0))
    por_tipo = {}
    for _, b in bans:
        por_tipo[b["tipo"]] = por_tipo.get(b["tipo"], 0) + 1
    eventos = []
    try:
        with open(AUDITORIA, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 256 * 1024))
            for l in f.read().decode("utf-8", "replace").splitlines()[-200:]:
                try:
                    eventos.append(json.loads(l))
                except ValueError:
                    pass
    except OSError:
        pass
    dado = {
        "gerado": t,
        "sentinela": {"ultima": ler("estado.json", {}),
                      "achados": [{"sev": v.get("sev"), "alvo": str(v.get("alvo"))[:200], "desc": str(v.get("desc"))[:300],
                                   "desde": v.get("primeiro", 0)} for v in list(achados.values())[:30]]},
        "banidor": {"ativos": len(bans), "por_tipo": por_tipo,
                    "recentes": [{"ip": ip, "motivo": b["motivo"], "tipo": b["tipo"], "desde": b.get("desde", 0),
                                  "ate": b["ate"]} for ip, b in bans[:50]]},
        "eventos": eventos[::-1],
        "config": dict(CFG),
        "faixas": {k: list(v) for k, v in FAIXAS.items()},
        "liberados": [{"rede": l.split("#", 1)[0].strip(), "nota": l.split("#", 1)[1].strip() if "#" in l else ""}
                      for l in liberados_linhas()],
        "max_liberados": MAX_LIBERADOS,
        "pedidos": estado["pedidos_res"][:20],
        "sal_girado": estado["sal_girado"],
        "robos": robos_resumo(),
        "r404": [{"t": t4, "ip": i4, "st": s4, "uri": u4} for t4, i4, s4, u4 in estado["r404"][::-1][:60]],
        "login": {"modo": modo_login(), "slug": (slug() or "")[1:],
                  "saida": segredo_publico("SAIDA_MODO") or "relatorio"},
        "max_ua": MAX_UA,
        "padrao": PADRAO,
    }
    try:
        d = os.path.dirname(destino)
        st = os.lstat(d)
        if st.st_uid != 0 or not stat.S_ISDIR(st.st_mode):
            return                                    # só grava em pasta do root (o PHP não pode trocar por link)
        tmp = os.path.join(d, ".guarda-estado.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(dado, f, ensure_ascii=False, separators=(",", ":"))
        os.chmod(tmp, 0o644)
        os.replace(tmp, destino)
    except OSError as e:
        log(f"painel: estado não gravado ({e})")


def limpar(estado):
    t = agora()
    for k, jan in (("falhas", max(JANELA, CFG["login_janela_min"] * 60)), ("n404", JANELA)):
        estado[k] = {ip: [x for x in v if t - x < jan] for ip, v in estado[k].items()}
        estado[k] = {ip: v for ip, v in estado[k].items() if v}
    estado["bans"] = {ip: b for ip, b in estado["bans"].items() if b["ate"] > t}
    estado["sucesso"] = {ip: v for ip, v in estado["sucesso"].items() if t - v < 86400}
    estado["dns"] = {ip: v for ip, v in estado["dns"].items() if t - v[1] < 86400}
    estado["historico"] = {ip: [h for h in v if t - h[0] < 7 * 86400] for ip, v in estado["historico"].items()}
    estado["historico"] = {ip: v for ip, v in estado["historico"].items() if v or ip in estado["bans"]}


def conteudo_geo(estado):
    linhas = ["# WP OpenSentinel: IPs banidos, gravado pelo woso-banidor. Não editar à mão (woso-banidor --banir/--desbanir)."]
    for ip in sorted(estado["bans"], key=lambda x: (":" in x, x)):
        if ip_valido(ip) is not None:                 # nada que não seja IP chega ao nginx
            linhas.append(f"{ip} 1;")
    return "\n".join(linhas) + "\n"


def conteudo_geo_robos():
    linhas = ["# WP OpenSentinel: faixas oficiais dos robôs do Google e do Bing, gravado pelo woso-banidor. O nginx nunca",
              "# responde o 403 de banido a estes endereços. Não editar à mão."]
    linhas += [f"{r} 1;" for r in faixas_robos()]
    return "\n".join(linhas) + "\n"


def conteudo_regras():
    """Os três arquivos das regras do painel. Sempre existem (o nginx inclui por glob); desligado = só comentário."""
    topo = "# WP OpenSentinel: regra do painel, gravada pelo woso-banidor. Não editar à mão.\n"
    liga = "0.0.0.0/0 1;\n::/0 1;\n"
    uas = "".join('"~*' + u.replace(".", "\\.").replace("+", "\\+") + '" 1;\n' for u in CFG["ua_bloqueados"])
    return {"woso-flag-6g.geo": topo + (liga if CFG["regras_6g"] else ""),
            "woso-flag-postua.geo": topo + (liga if CFG["post_sem_ua"] else ""),
            "woso-ua.map": topo + uas}


def aplicar_geo(estado):
    arquivos = []                                     # (destino, novo, antigo)
    regras = conteudo_regras()
    for nome, novo in ((GEO, conteudo_geo(estado)), (ROBOS_GEO, conteudo_geo_robos()), *regras.items()):
        destino = os.path.join(SAIDA, nome)
        try:
            with open(destino, encoding="utf-8") as f:
                antigo = f.read()
        except FileNotFoundError:
            antigo = None
        if novo != antigo:
            arquivos.append((destino, novo, antigo))
    pendente = os.path.join(ESTADO, "nginx-reload-pendente")
    sem_nginx = bool(os.environ.get("WOSO_BANIDOR_SEM_NGINX"))
    if not arquivos and (sem_nginx or not os.path.exists(pendente)):
        return False
    if not sem_nginx:
        os.makedirs(ESTADO, mode=0o700, exist_ok=True)
        gravar(pendente, "1\n")
    for destino, novo, _ in arquivos:
        gravar(destino, novo, 0o644)
    if sem_nginx:
        return True
    ctr = nginx_ctr()
    t = subprocess.run(["docker", "exec", ctr, "nginx", "-t", "-q"], capture_output=True, text=True, timeout=60, check=False)
    if t.returncode != 0:
        for destino, _, antigo in arquivos:
            if antigo is None:
                os.unlink(destino)
            else:
                gravar(destino, antigo, 0o644)
        raise RuntimeError(f"nginx -t recusou as listas (voltei as anteriores): {t.stderr.strip()[-200:]}")
    subprocess.run(["docker", "exec", ctr, "nginx", "-s", "reload"], capture_output=True, timeout=60, check=True)
    os.unlink(pendente)
    return True


def alerta(estado, chave, assunto, corpo, para="tecnico", intervalo=6 * 3600):
    if agora() - estado["avisos"].get(chave, 0) < intervalo:
        return
    cmd = ["woso-enviar-alerta"] + (["-p", para] if para != "root" else []) + [assunto]
    try:
        r = subprocess.run(cmd, input=corpo, text=True, timeout=60, check=False,
                           env=dict(os.environ, WOSO_ALERTA_ORIGEM="woso-banidor"))
        if r.returncode == 0:
            estado["avisos"][chave] = agora()
    except Exception as e:  # noqa: BLE001
        log(f"envio falhou: {e}")


def importar_aios(estado):
    projeto = os.environ["PROJETO"]
    ctr = subprocess.run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={projeto}",
                          "--filter", "label=com.docker.compose.service=db"],
                         capture_output=True, text=True, timeout=30, check=False).stdout.split()
    if not ctr:
        raise RuntimeError("container do banco não encontrado")
    sql = ("SELECT HEX(blocked_ip), IFNULL(created,0) FROM `wp_aiowps_permanent_block` WHERE unblock=0;\n")
    r = subprocess.run(["docker", "exec", "-i", ctr[0], "sh", "-c",
                        'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -N -B "$MYSQL_DATABASE"'],
                       input=sql, capture_output=True, text=True, timeout=90, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"consulta falhou: {r.stderr[:200]}")
    prot, n, pulados = Protegidos(estado), 0, 0
    for linha in r.stdout.splitlines():
        partes = linha.split("\t")
        if len(partes) != 2:
            continue
        ip = bytes.fromhex(partes[0]).decode("ascii", "replace").strip()
        criado = int(partes[1] or 0)
        ate = (criado or agora()) + AIOS_DIAS * 86400
        if ate <= agora() or ip_valido(ip) is None or prot.motivo(ip, False):
            pulados += 1
            continue
        if ip not in estado["bans"] or estado["bans"][ip]["ate"] < ate:
            estado["bans"][ip] = {"ate": ate, "motivo": "lista permanente do AIOS (404)", "tipo": "aios", "desde": criado}
            n += 1
    return n, pulados


def main(argv):
    os.umask(0o077)
    carregar_config()
    estado = ler_estado()
    cmd = argv[0] if argv else ""
    if cmd == "--estado":
        t = agora()
        tipos = {}
        for b in estado["bans"].values():
            if b["ate"] > t:
                tipos[b["tipo"]] = tipos.get(b["tipo"], 0) + 1
        print(json.dumps({"banidos": sum(tipos.values()), "por_tipo": tipos, "ultimo_log": estado["ultimo"]},
                         ensure_ascii=False))
        return 0
    if cmd == "--listar":
        for ip, b in sorted(estado["bans"].items(), key=lambda kv: kv[1]["ate"]):
            if b["ate"] > agora():
                print(f"{ip}\taté {time.strftime('%d/%m %H:%M', time.localtime(b['ate']))}\t{b['tipo']}\t{b['motivo']}")
        return 0
    if cmd == "--desbanir" and len(argv) == 2:
        if estado["bans"].pop(argv[1], None) is None:
            print("IP não está banido", file=sys.stderr)
        estado["falhas"].pop(argv[1], None)
        estado["n404"].pop(argv[1], None)
        estado["historico"].pop(argv[1], None)
        aplicar_geo(estado)
        gravar_estado(estado)
        log(f"desbanido à mão: {argv[1]}")
        return 0
    if cmd == "--banir" and len(argv) >= 3:
        ip = argv[1]
        minutos = int(argv[2]) if len(argv) >= 4 and argv[2].isdigit() else MANUAL_MIN
        motivo = " ".join(argv[3:] if len(argv) >= 4 and argv[2].isdigit() else argv[2:])
        mot = Protegidos(estado).motivo(ip, False)
        if mot:
            print(f"recusado: {mot}", file=sys.stderr)
            return 2
        banir(estado, ip, minutos, "manual: " + motivo, "manual", agora())
        aplicar_geo(estado)
        gravar_estado(estado)
        log(f"banido à mão: {ip} por {minutos} min ({motivo})")
        return 0
    if cmd == "--importar-aios":
        n, pulados = importar_aios(estado)
        limpar(estado)
        aplicar_geo(estado)
        gravar_estado(estado)
        log(f"lista permanente do AIOS importada: {n} IP(s) novos, {pulados} pulado(s)")
        print(f"{n} importados, {pulados} pulados (vencidos, inválidos ou protegidos)")
        return 0
    if cmd not in ("", "--seco"):
        print(__doc__, file=sys.stderr)
        return 2

    seco = cmd == "--seco"
    if not seco:
        try:
            atualizar_faixas_robos(estado)
        except Exception as e:  # noqa: BLE001
            log(f"faixas de robôs: atualização falhou ({str(e)[:100]})")
    prot = Protegidos(estado)
    tirar_bans_de_robos(estado, prot.robos)
    try:
        novos = [] if seco else eventos_php(estado, prot)        # antes do nginx: login_ok zera as falhas
        novos_nginx, ignorados = processar(estado, prot)
        novos += novos_nginx
        if not seco:
            processar_pedidos(estado, Protegidos(estado))
    except Exception as e:  # noqa: BLE001
        log(f"leitura do log falhou: {e}")
        if not seco:
            alerta(estado, "falha-log", "AVISO banidor: não conseguiu ler o log do nginx",
                   f"O quê: {str(e)[:300]}\nO que fazer: journalctl -t woso-banidor -n 30\n")
            gravar_estado(estado)
        return 1
    if len(novos) > FREIO:
        log(f"FREIO: {len(novos)} bans novos numa rodada; nada aplicado")
        if not seco:
            for ip, _, _ in novos:
                estado["bans"].pop(ip, None)
            alerta(estado, "freio", "CRITICO banidor: bans em massa bloqueados pelo freio",
                   f"O quê: {len(novos)} IPs seriam banidos numa só rodada (limite {FREIO}); nada foi aplicado\n"
                   "O que fazer: conferir o IP real no log do nginx (real_ip/Cloudflare); journalctl -t woso-banidor\n",
                   para="root", intervalo=3600)
            gravar_estado(estado)
        return 1
    for ip, minutos, tipo in novos:
        log(f"banido {ip} por {minutos} min ({tipo})")
    for ip, mot in ignorados.items():
        log(f"não banido {ip}: {mot}")
    if seco:
        print(json.dumps({"novos": novos, "ignorados": ignorados}, ensure_ascii=False))
        return 0
    limpar(estado)
    try:
        mudou = aplicar_geo(estado)
    except Exception as e:  # noqa: BLE001
        log(str(e))
        alerta(estado, "geo", "AVISO banidor: lista de banidos não aplicada", f"O quê: {str(e)[:300]}\n")
        gravar_estado(estado)
        return 1
    hora = [h for v in estado["historico"].values() for h in v if agora() - h[0] < 3600]
    if len(hora) > 60:
        alerta(estado, "pico", f"AVISO banidor: {len(hora)} bans na última hora",
               f"O quê: {len(hora)} bans na última hora (ataque em curso ou regra agressiva demais)\n"
               "O que fazer: woso-banidor --listar; journalctl -t woso-banidor\n")
    rotinas(estado, novos)
    gravar_estado(estado)
    exportar_painel(estado)
    if novos or mudou:
        log(f"rodada: {len(novos)} ban(s) novo(s); {len(estado['bans'])} ativo(s); nginx {'recarregado' if mudou else 'igual'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
