#!/usr/bin/python3 -I
"""Sentinela do site WOSO (WO OpenSentinel, fase 1; docs/manual.md).

Roda no HOST como root, fora do alcance do PHP, a cada 5 min (woso-sentinela.timer, pelo wrapper
/usr/local/sbin/woso-sentinela, que segura o flock). Só LÊ o site: o volume do WordPress e o banco (SELECT).

Arquivos
  - Árvore de código (tudo, menos as pastas graváveis pelo PHP e o wp-config.php, que tem vigia próprio):
    novo, alterado (sha256), removido, link simbólico, troca de dono/permissão. Hash só do que mudou de
    metadado (tamanho, mtime, ctime, inode); o ctime não volta atrás sem root, então um "touch" não esconde nada.
  - Pastas graváveis pelo PHP (uploads, cache, upgrade...): só arquivos perigosos (extensão executável, mesmo dupla
    como x.php.jpg; .htaccess/.user.ini; conteúdo com "<?php" ou "__halt_compiler", conferido só no que mudou).
    PHP inerte (só comentários, ou dados depois de "<?php __halt_compiler();"/"exit;") não conta.
  - Qualquer item da árvore de código com dono www-data.
Banco (um docker exec por rodada, só SELECT, valores em HEX)
  - usuários novos/removidos, mudança de papel, troca de e-mail e de senha de usuário privilegiado;
  - siteurl, home, admin_email, users_can_register, default_role, <prefixo>user_roles, active_plugins, tema.
Alertas (woso-enviar-alerta)
  - CRITICO para root (os dois destinatários) no achado novo e LEMBRETE a cada 6 h enquanto houver achado crítico
    aberto; AVISO para "tecnico"; RESOLVIDO quando some.
  - Achado só fecha quando o arquivo volta ao estado de referência ou alguém aceita no host (--aceitar).
Uso
  sentinela.py                     rodada (timer)
  sentinela.py --referencia        grava a referência com o estado atual, sem alerta (instalação/importação)
  sentinela.py --aceitar MOTIVO [--so PREFIXO|banco]
                                   aceita o estado atual como referência (tudo, um prefixo de caminho ou só o banco)
  sentinela.py --estado            imprime o resumo (JSON) da última rodada
  sentinela.py --listar            imprime os achados abertos, sem alertar e sem mexer no estado
Testes: SITE_DIR=<cópia> ESTADO=<dir> WOSO_SENTINELA_DB_CMD="<comando que lê SQL e imprime TSV>" e um
woso-enviar-alerta falso no PATH (testes/sentinela/rodar.sh).
"""
import hashlib
import json
import os
import re
import shlex
import socket
import stat
import subprocess
import sys
import time

ESTADO = os.environ.get("ESTADO", "/var/lib/woso-sentinela")
LEMBRETE_S = int(os.environ.get("WOSO_SENTINELA_LEMBRETE_S", str(6 * 3600)))
HASH_MAX = 64 * 1024 * 1024          # arquivo maior que isso: só metadados (não há nada legítimo desse tamanho no código)
SNIFF_MAX = 4 * 1024 * 1024          # poliglota: lê até 4 MiB (início e fim)
LISTA_MAX = 10                       # linhas de detalhe no e-mail (o resto vai para o relatório em ESTADO)
WWW_UID = 33
MAX_ENTRADAS = 300000                # o site tem ~18 mil; muito acima disso é enchimento (ataque ou backup esquecido)
MAX_USUARIOS = 5000

# Pastas graváveis pelo PHP (dono www-data): só arquivos perigosos são vigiados.
LIVRES = (
    "wp-content/uploads", "wp-content/cache", "wp-content/upgrade", "wp-content/upgrade-temp-backup",
    "wp-content/aiowps_backups", "wp-content/aios_quarantine",
)
IGNORAR = {"wp-config.php"}          # vigiado pelo woso-alerta-wpconfig (diff por linha, sem valores)
EXEC_RE = re.compile(r"\.(php\d*|phtml|pht|phps|phar|inc|cgi|pl|py|sh|asp|aspx|jsp)(\.|$)", re.I)
CONF_NOMES = {".htaccess", ".htpasswd", ".user.ini", "php.ini", "web.config"}
CODIGO_CRIT_RE = re.compile(r"\.(js|mjs|cjs|json|svg|html?)$", re.I)   # no código, também críticos
POLI_RE = re.compile(rb"<\?php|__halt_compiler", re.I)
# Arquivo PHP inerte (não executa nada): só comentários ("Silence is golden"), ou dados depois de um
# "<?php __halt_compiler();" / "exit;" / "die;" logo no início (como o settings.php do firewall do AIOS).
# Comentário de linha não pode conter "?>" (fecharia o bloco PHP e abriria espaço para outro).
INERTE_RE = re.compile(
    rb"\A<\?php(?:\s|//(?:(?!\?>)[^\n])*|#(?!\[)(?:(?!\?>)[^\n])*|/\*(?:(?!\*/).)*\*/)*\Z"
    rb"|\A<\?php\s+(?:__halt_compiler\s*\(\s*\)|exit|die)\s*;", re.I | re.S)
INERTE_MAX = 1024 * 1024
PRIV_ROLES = {"administrator", "editor", "shop_manager", "wpseo_manager"}
OPC_CRIT = ("siteurl", "home", "admin_email", "users_can_register", "default_role", "@user_roles")
OPC_AVISO = ("active_plugins", "template", "stylesheet")


def agora():
    return int(time.time())


def quando(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts))


def log(msg):
    try:
        subprocess.run(["logger", "-t", "woso-sentinela", "--", msg], check=False, timeout=10)
    except Exception:
        pass
    if not os.environ.get("INVOCATION_ID"):
        print(msg, file=sys.stderr)


def ler_json(nome, padrao):
    try:
        with open(os.path.join(ESTADO, nome), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return padrao


def gravar_json(nome, dado):
    caminho = os.path.join(ESTADO, nome)
    tmp = caminho + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(dado, f, ensure_ascii=False, separators=(",", ":"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, caminho)


def mascarar(login):
    login = login or ""
    return (login[:3] + "…(" + str(len(login)) + ")") if len(login) > 3 else "…(" + str(len(login)) + ")"


# ---------------------------------------------------------------- arquivos

def livre(rel):
    return any(rel == p or rel.startswith(p + "/") for p in LIVRES)


def perigoso_nome(rel):
    nome = rel.rsplit("/", 1)[-1]
    return bool(EXEC_RE.search(nome)) or nome.lower() in CONF_NOMES


def abrir(caminho, st):
    """Abre SÓ o arquivo regular que a varredura viu (mesmo dispositivo e inode), sem seguir link no último
    componente e sem bloquear (FIFO). Troca por link/outro arquivo entre o lstat e o open: devolve None."""
    try:
        fd = os.open(caminho, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        fs = os.fstat(fd)
        if stat.S_ISREG(fs.st_mode) and (fs.st_dev, fs.st_ino) == (st.st_dev, st.st_ino):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def ler(fd, limite, inicio=0):
    partes, falta = [], limite
    os.lseek(fd, inicio, os.SEEK_SET)
    while falta > 0:
        b = os.read(fd, min(falta, 1 << 20))
        if not b:
            break
        partes.append(b)
        falta -= len(b)
    return b"".join(partes)


def inerte(caminho, st):
    if st.st_size > INERTE_MAX:
        return False
    fd = abrir(caminho, st)
    if fd is None:
        return False
    try:
        return bool(INERTE_RE.match(ler(fd, st.st_size)))
    except OSError:
        return False
    finally:
        os.close(fd)


def sha256(caminho, st):
    """sha256 dos st_size bytes vistos na varredura (arquivo que cresce depois muda de metadado e volta na próxima)."""
    if st.st_size > HASH_MAX:
        return f"grande:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"
    fd = abrir(caminho, st)
    if fd is None:
        return f"ilegivel:{st.st_ctime_ns}"
    h, falta = hashlib.sha256(), st.st_size
    try:
        while falta > 0:
            b = os.read(fd, min(falta, 1 << 20))
            if not b:
                break
            h.update(b)
            falta -= len(b)
    except OSError:
        return f"ilegivel:{st.st_ctime_ns}"
    finally:
        os.close(fd)
    return h.hexdigest()


def poliglota(caminho, st):
    fd = abrir(caminho, st)
    if fd is None:
        return False
    try:
        if st.st_size <= SNIFF_MAX:
            return bool(POLI_RE.search(ler(fd, st.st_size)))
        meio = SNIFF_MAX // 2
        return bool(POLI_RE.search(ler(fd, meio)) or POLI_RE.search(ler(fd, meio, st.st_size - meio)))
    except OSError:
        return False
    finally:
        os.close(fd)


def varrer(raiz, cache, limiar_ns):
    """Inventário atual.
    Código: todo arquivo, com hash reaproveitado do cache quando o metadado não mudou.
    Pastas graváveis: só o que é perigoso entra no inventário (o resto nem é guardado, para um atacante não inchar o
    estado). O conteúdo (poliglota) só é lido no arquivo com ctime posterior ao início da rodada anterior
    (limiar_ns; o ctime não volta atrás sem root) ou no primeiro inventário (limiar_ns None)."""
    atual, dirs_www, total = {}, [], 0
    pilha = [""]
    while pilha:
        rel_dir = pilha.pop()
        try:
            it = os.scandir(os.path.join(raiz, rel_dir) if rel_dir else raiz)
        except OSError:
            continue
        with it:
            for e in it:
                rel = (rel_dir + "/" + e.name) if rel_dir else e.name
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                total += 1
                eh_livre = livre(rel)
                if stat.S_ISDIR(st.st_mode):
                    if st.st_uid == WWW_UID and not eh_livre:
                        dirs_www.append(rel)
                    pilha.append(rel)
                    continue
                if rel in IGNORAR:
                    continue
                meta = [st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino]
                reg = {"m": meta, "u": st.st_uid, "mo": stat.S_IMODE(st.st_mode)}
                if stat.S_ISLNK(st.st_mode):
                    try:
                        reg["l"] = os.readlink(e.path)
                    except OSError:
                        reg["l"] = "?"
                elif not stat.S_ISREG(st.st_mode):
                    reg["x"] = "especial"
                anterior = cache.get(rel)
                mesmo = anterior is not None and anterior.get("m") == meta
                if not eh_livre:
                    if "l" not in reg and "x" not in reg:
                        reg["h"] = anterior["h"] if mesmo and anterior.get("h") else sha256(e.path, st)
                    atual[rel] = reg
                    continue
                reg["z"] = 1
                if "l" in reg or "x" in reg:
                    reg["p"] = 1
                elif mesmo:                                  # já classificado na rodada anterior
                    for k in ("p", "in", "h"):
                        if k in anterior:
                            reg[k] = anterior[k]
                else:
                    perigo = perigoso_nome(rel)
                    if not perigo and (anterior is not None or limiar_ns is None or st.st_ctime_ns >= limiar_ns):
                        perigo = poliglota(e.path, st)
                    if perigo:
                        if inerte(e.path, st):
                            reg["in"] = 1
                        else:
                            reg["p"] = 1
                            reg["h"] = sha256(e.path, st)
                if "p" in reg or "in" in reg:
                    atual[rel] = reg
    return atual, dirs_www, total


def gravidade_codigo(rel):
    nome = rel.rsplit("/", 1)[-1]
    return "CRITICO" if (perigoso_nome(rel) or CODIGO_CRIT_RE.search(nome)) else "AVISO"


def comparar_arquivos(base, atual, dirs_www):
    achados = {}

    def add(sev, tipo, rel, assin, desc):
        achados[f"arq:{tipo}:{rel}:{assin}"] = {"sev": sev, "tipo": tipo, "alvo": rel, "desc": desc}

    for rel, a in atual.items():
        b = base.get(rel)
        if a.get("z"):                                   # pasta gravável: só o que é perigoso
            if not a.get("p"):
                continue
            if b and b.get("h") == a.get("h") and b.get("l") == a.get("l") and b.get("p"):
                continue
            motivo = "link simbólico" if "l" in a else ("arquivo especial" if "x" in a else (
                "executável" if perigoso_nome(rel) else "conteúdo PHP (poliglota)"))
            add("CRITICO", "perigoso", rel, a.get("h") or a.get("l") or "x",
                f"{'alterado' if b else 'novo'} em pasta gravável pelo PHP: {motivo}")
            continue
        if b is None:
            sev = "CRITICO" if ("l" in a or "x" in a) else gravidade_codigo(rel)
            add(sev, "novo", rel, a.get("h") or a.get("l") or "x", "arquivo novo no código")
        elif a.get("h") != b.get("h") or a.get("l") != b.get("l") or ("x" in a) != ("x" in b):
            add(gravidade_codigo(rel) if "l" not in a else "CRITICO", "alterado", rel,
                a.get("h") or a.get("l") or "x", "conteúdo alterado")
        elif a.get("u") != b.get("u") or a.get("mo") != b.get("mo"):
            sev = "CRITICO" if a.get("u") == WWW_UID or (a.get("mo", 0) & 0o002) else "AVISO"
            add(sev, "permissao", rel, f"{a.get('u')}-{a.get('mo')}",
                f"dono/permissão mudou ({b.get('u')}/{oct(b.get('mo') or 0)} -> {a.get('u')}/{oct(a.get('mo') or 0)})")
    for rel, b in base.items():
        if rel in atual or b.get("z"):
            continue
        add(gravidade_codigo(rel), "removido", rel, b.get("h") or "x", "arquivo removido do código")
    if dirs_www:
        add("CRITICO", "gravavel", f"{len(dirs_www)} pasta(s)", hashlib.sha256("\n".join(sorted(dirs_www)).encode()).hexdigest()[:16],
            "pastas do código com dono www-data (endurecimento desfeito): " + ", ".join(sorted(dirs_www)[:5]))
    return achados


# ---------------------------------------------------------------- banco

def prefixo_tabelas(raiz):
    try:
        with open(os.path.join(raiz, "wp-config.php"), encoding="utf-8", errors="replace") as f:
            m = re.search(r"^\s*\$table_prefix\s*=\s*['\"]([A-Za-z0-9_]+)['\"]\s*;", f.read(), re.M)
    except OSError:
        m = None
    return m.group(1) if m else None


def comando_banco():
    cmd = os.environ.get("WOSO_SENTINELA_DB_CMD")
    if cmd:
        return shlex.split(cmd)
    projeto = os.environ["PROJETO"]
    ctr = subprocess.run(
        ["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={projeto}",
         "--filter", "label=com.docker.compose.service=db"],
        capture_output=True, text=True, timeout=30, check=False).stdout.split()
    if not ctr:
        raise RuntimeError("container do banco não encontrado")
    # A senha fica dentro do container (variável do próprio container); nada passa pela linha de comando do host.
    return ["docker", "exec", "-i", ctr[0], "sh", "-c",
            'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -N -B --connect-timeout=10 "$MYSQL_DATABASE"']


def consultar_banco(p):
    opcoes = ",".join(f"'{o.replace('@', p)}'" for o in OPC_CRIT + OPC_AVISO)
    sql = (
        "SET SESSION TRANSACTION READ ONLY;\n"
        "SELECT '#usuarios';\n"
        f"SELECT ID, HEX(user_login), user_registered, SHA2(user_pass,256), SHA2(LOWER(user_email),256) FROM `{p}users` ORDER BY ID LIMIT {MAX_USUARIOS + 1};\n"
        "SELECT '#papeis';\n"
        f"SELECT user_id, HEX(meta_value) FROM `{p}usermeta` WHERE meta_key='{p}capabilities' ORDER BY user_id LIMIT {MAX_USUARIOS + 1};\n"
        "SELECT '#opcoes';\n"
        f"SELECT HEX(option_name), SHA2(option_value,256), HEX(LEFT(option_value,4000)) FROM `{p}options` "
        f"WHERE option_name IN ({opcoes});\n"
        "SELECT '#fim';\n"
    )
    r = subprocess.run(comando_banco(), input=sql, capture_output=True, text=True, timeout=90, check=False)
    if r.returncode != 0 or "#fim" not in r.stdout:
        raise RuntimeError(f"consulta falhou (código {r.returncode}): {r.stderr.strip()[:200]}")
    secoes, atual = {}, None
    for linha in r.stdout.splitlines():
        if linha.startswith("#"):
            atual = linha[1:].strip()
            secoes[atual] = []
        elif atual and linha:
            secoes[atual].append(linha.split("\t"))
    dx = lambda h: bytes.fromhex(h).decode("utf-8", "replace")
    usuarios = {}
    for c in secoes.get("usuarios", []):
        if len(c) == 5:
            usuarios[c[0]] = {"login": dx(c[1]), "reg": c[2], "senha": c[3], "email": c[4], "papeis": []}
    for c in secoes.get("papeis", []):
        if len(c) == 2 and c[0] in usuarios:
            usuarios[c[0]]["papeis"] = sorted(set(re.findall(r's:\d+:"([A-Za-z0-9_-]+)";b:1;', dx(c[1]))))
    opcoes_d = {}
    for c in secoes.get("opcoes", []):
        if len(c) == 3:
            nome = dx(c[0])
            if p and nome == p + "user_roles":
                nome = "@user_roles"
            opcoes_d[nome] = {"h": c[1], "v": dx(c[2]) if nome in ("active_plugins", "template", "stylesheet",
                                                                    "users_can_register", "default_role") else ""}
    if not usuarios:
        raise RuntimeError("nenhum usuário lido (tabela errada?)")
    return {"usuarios": usuarios, "opcoes": opcoes_d}


def plugins(v):
    return set(re.findall(r's:\d+:"([^"]+)";', v or ""))


def comparar_banco(base, atual):
    achados = {}

    def add(sev, tipo, alvo, assin, desc):
        achados[f"db:{tipo}:{alvo}:{assin}"] = {"sev": sev, "tipo": tipo, "alvo": alvo, "desc": desc}

    bu, au = base.get("usuarios", {}), atual.get("usuarios", {})
    if len(au) > MAX_USUARIOS:
        add("CRITICO", "usuarios-em-massa", "usuarios", str(len(au)),
            f"mais de {MAX_USUARIOS} usuários no banco (o site tem poucos): criação em massa?")
    for uid, a in au.items():
        priv = bool(set(a["papeis"]) & PRIV_ROLES)
        nome = f"usuário {uid} {mascarar(a['login'])}"
        b = bu.get(uid)
        if b is None:
            add("CRITICO" if priv else "AVISO", "usuario-novo", uid, ",".join(a["papeis"]),
                f"{nome} criado em {a['reg']} com papel {','.join(a['papeis']) or 'nenhum'}")
            continue
        if a["papeis"] != b["papeis"]:
            add("CRITICO" if priv else "AVISO", "papel", uid, ",".join(a["papeis"]),
                f"{nome}: papel {','.join(b['papeis']) or 'nenhum'} -> {','.join(a['papeis']) or 'nenhum'}")
        if priv and a["email"] != b["email"]:
            add("CRITICO", "email", uid, a["email"][:16], f"{nome} (privilegiado): e-mail trocado")
        if priv and a["senha"] != b["senha"]:
            add("AVISO", "senha", uid, a["senha"][:16], f"{nome} (privilegiado): senha trocada")
        if a["login"] != b["login"]:
            add("CRITICO" if priv else "AVISO", "login", uid, a["login"], f"{nome}: nome de login trocado")
    for uid, b in bu.items():
        if uid not in au:
            add("AVISO", "usuario-removido", uid, "x", f"usuário {uid} {mascarar(b['login'])} removido")
    bo, ao = base.get("opcoes", {}), atual.get("opcoes", {})
    for nome in OPC_CRIT + OPC_AVISO:
        a, b = ao.get(nome), bo.get(nome)
        if (a or {}).get("h") == (b or {}).get("h"):
            continue
        rotulo = "papéis e capacidades (user_roles)" if nome == "@user_roles" else nome
        if nome == "active_plugins":
            mais = sorted(plugins((a or {}).get("v")) - plugins((b or {}).get("v")))
            menos = sorted(plugins((b or {}).get("v")) - plugins((a or {}).get("v")))
            desc = "plugins ativos mudaram: " + "; ".join(
                x for x in ("ativado " + ", ".join(mais) if mais else "", "desativado " + ", ".join(menos) if menos else "") if x)
            add("AVISO", "opcao", nome, (a or {}).get("h", "x")[:16], desc)
        elif nome in OPC_CRIT:
            extra = f" ({(b or {}).get('v', '?')} -> {(a or {}).get('v', '?')})" if nome in ("users_can_register", "default_role") else ""
            add("CRITICO", "opcao", nome, (a or {}).get("h", "x")[:16], f"opção crítica {rotulo} mudou{extra}")
        else:
            add("AVISO", "opcao", nome, (a or {}).get("h", "x")[:16],
                f"{rotulo}: {(b or {}).get('v', '?')} -> {(a or {}).get('v', '?')}")
    return achados


# ---------------------------------------------------------------- alertas

def enviar(assunto, corpo, para=None):
    cmd = ["woso-enviar-alerta"] + (["-p", para] if para else []) + [assunto]
    try:
        r = subprocess.run(cmd, input=corpo, text=True, timeout=60, check=False,
                           env=dict(os.environ, WOSO_ALERTA_ORIGEM="woso-sentinela"))
        return r.returncode == 0
    except Exception as e:  # noqa: BLE001
        log(f"envio falhou: {e}")
        return False


CONTROLE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def limpo(texto, n=200):
    """Texto vindo do site (nome de arquivo, login, nome de plugin) vai para o e-mail sem quebra de linha nem
    caractere de controle (não injeta linhas "Rótulo: valor" no modelo do alerta) e com tamanho limitado."""
    t = CONTROLE_RE.sub("?", str(texto))
    return t if len(t) <= n else t[:n] + "…"


def corpo_lista(oque, itens, fazer, relatorio):
    linhas = [f"O quê: {oque}", f"Quando: {time.strftime('%Y-%m-%d %H:%M %Z')}",
              f"Onde: {socket.gethostname()}", f"O que fazer: {fazer}", "--- log ---"]
    for i in itens[:LISTA_MAX]:
        linhas.append(limpo(f"{i['alvo']}: {i['desc']}", 300))
    if len(itens) > LISTA_MAX:
        linhas.append(f"... e mais {len(itens) - LISTA_MAX}; lista completa em {relatorio}")
    return "\n".join(linhas) + "\n"


def relatorio(itens, ts):
    d = os.path.join(ESTADO, "relatorios")
    os.makedirs(d, mode=0o700, exist_ok=True)
    caminho = os.path.join(d, time.strftime("%Y%m%d-%H%M%S", time.localtime(ts)) + ".txt")
    with open(os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        for i in itens:
            f.write(f"{i['sev']}\t{i['tipo']}\t{limpo(i['alvo'], 4000)}\t{limpo(i['desc'], 4000)}\n")
    nomes = sorted(os.listdir(d))
    for velho in nomes[:-200]:
        try:
            os.unlink(os.path.join(d, velho))
        except OSError:
            pass
    return caminho


FAZER_CRIT = ("tratar como possível invasão: não mexer nos arquivos, avisar o responsável técnico; "
              "se a mudança for legítima (atualização feita por nós), aceitar no host com "
              "'sudo woso-sentinela --aceitar \"motivo\"'")


def alertar(abertos, anteriores, ts):
    novos = [dict(v, id=k) for k, v in abertos.items() if k not in anteriores]
    for k, v in abertos.items():
        v["primeiro"] = anteriores.get(k, {}).get("primeiro", ts)
        v["lembrado"] = anteriores.get(k, {}).get("lembrado", ts if k not in anteriores else 0)
    crit_novos = [n for n in novos if n["sev"] == "CRITICO"]
    aviso_novos = [n for n in novos if n["sev"] != "CRITICO"]
    if crit_novos:
        rel = relatorio(crit_novos, ts)
        if enviar(f"CRITICO sentinela: {len(crit_novos)} alteração(ões) suspeita(s) no site",
                  corpo_lista(f"{len(crit_novos)} achado(s) crítico(s) novo(s) no site", crit_novos, FAZER_CRIT, rel)):
            log(f"alerta CRITICO enviado: {len(crit_novos)} achado(s) novo(s); relatório {rel}")
        else:
            for n in crit_novos:            # não conseguiu avisar: tenta de novo na próxima rodada
                abertos.pop(n["id"], None)
    if aviso_novos:
        rel = relatorio(aviso_novos, ts)
        if enviar(f"AVISO sentinela: {len(aviso_novos)} mudança(s) no site",
                  corpo_lista(f"{len(aviso_novos)} mudança(s) não críticas", aviso_novos,
                              "conferir se foram feitas por nós; aceitar com 'sudo woso-sentinela --aceitar \"motivo\"'", rel),
                  para="tecnico"):
            log(f"aviso enviado: {len(aviso_novos)} mudança(s)")
        else:
            for n in aviso_novos:
                abertos.pop(n["id"], None)
    # Lembrete: crítico aberto que não foi lembrado nas últimas LEMBRETE_S.
    vencidos = [dict(v, id=k) for k, v in abertos.items()
                if v["sev"] == "CRITICO" and k in anteriores and ts - (v.get("lembrado") or 0) >= LEMBRETE_S]
    if vencidos:
        todos = [dict(v, id=k) for k, v in abertos.items() if v["sev"] == "CRITICO"]
        desde = min(v["primeiro"] for v in todos)
        rel = relatorio(todos, ts)
        if enviar(f"CRITICO sentinela: LEMBRETE, {len(todos)} achado(s) crítico(s) aberto(s) desde {quando(desde)}",
                  corpo_lista(f"{len(todos)} achado(s) crítico(s) continuam abertos (aberto desde {quando(desde)})",
                              todos, FAZER_CRIT, rel)):
            for v in abertos.values():
                if v["sev"] == "CRITICO":
                    v["lembrado"] = ts
            log(f"lembrete CRITICO enviado: {len(todos)} achado(s) aberto(s)")
    alvos_abertos = {v["alvo"] for v in abertos.values()}
    resolvidos = [dict(v, id=k) for k, v in anteriores.items()
                  if k not in abertos and v.get("sev") == "CRITICO" and v["alvo"] not in alvos_abertos]
    if resolvidos:
        enviar(f"RESOLVIDO sentinela: {len(resolvidos)} achado(s) crítico(s) fechado(s)",
               corpo_lista(f"{len(resolvidos)} achado(s) crítico(s) voltaram ao estado de referência ou foram aceitos",
                           resolvidos, "nada; só registro", "-"), para="tecnico")
    return abertos


# ---------------------------------------------------------------- principal

def raiz_site():
    d = os.environ.get("SITE_DIR")
    if d:
        return d
    vol = os.environ["PROJETO"] + "_wp-data"
    r = subprocess.run(["docker", "volume", "inspect", "-f", "{{.Mountpoint}}", vol],
                       capture_output=True, text=True, timeout=30, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def main(argv):
    modo, motivo, so = "rodada", "", None
    args = list(argv)
    if args and args[0] in ("--referencia", "--estado", "--listar"):
        modo = args.pop(0)[2:]
    elif args and args[0] == "--aceitar":
        modo = "aceitar"
        args.pop(0)
        if not args or args[0].startswith("--"):
            print("uso: --aceitar MOTIVO [--so PREFIXO|banco]", file=sys.stderr)
            return 2
        motivo = args.pop(0)
        if args[:1] == ["--so"] and len(args) == 2:
            so = args[1].strip("/")
            args = []
    if args:
        print(__doc__, file=sys.stderr)
        return 2
    os.umask(0o077)
    os.makedirs(ESTADO, mode=0o700, exist_ok=True)

    if modo == "estado":
        print(json.dumps(ler_json("estado.json", {}), ensure_ascii=False, indent=1))
        return 0
    if modo == "listar":
        for k, v in sorted(ler_json("achados.json", {}).items(), key=lambda kv: (kv[1]["sev"], kv[0])):
            print(f"{v['sev']}\t{quando(v.get('primeiro', 0))}\t{limpo(v['alvo'], 400)}\t{limpo(v['desc'], 400)}")
        return 0

    inicio = time.monotonic()
    ts = agora()
    if modo == "rodada" and os.path.exists(os.environ.get("WOSO_MANUTENCAO", "/var/lib/woso-autoheal/manutencao")):
        log("manutenção ativa: rodada pulada")
        return 0
    raiz = raiz_site()
    anteriores = ler_json("achados.json", {})
    abertos = {}
    falhas = []
    if not raiz or not os.path.isfile(os.path.join(raiz, "wp-load.php")):
        falhas.append(("volume", "volume do site não encontrado ou sem WordPress"))
        atual_arq, dirs_www, total = None, [], 0
    else:
        try:
            cache = ler_json("cache-arquivos.json", {})
        except ValueError:                      # cache corrompido: só custa refazer os hashes
            cache = {}
        inicio_ns = time.time_ns() - 5 * 10**9
        atual_arq, dirs_www, total = varrer(raiz, cache.get("arq", {}), cache.get("limiar"))
        gravar_json("cache-arquivos.json", {"limiar": inicio_ns, "arq": atual_arq})
        if total > MAX_ENTRADAS:
            falhas.append(("massa", f"{total} entradas no volume do site (limite {MAX_ENTRADAS}): enchimento anormal?"))
    atual_db = None
    if raiz:
        p = prefixo_tabelas(raiz)
        if not p:
            falhas.append(("banco", "prefixo das tabelas não encontrado no wp-config.php"))
        else:
            try:
                atual_db = consultar_banco(p)
            except Exception as e:  # noqa: BLE001
                falhas.append(("banco", f"banco ilegível: {e}"))

    base_arq = ler_json("base-arquivos.json", None)
    base_db = ler_json("base-banco.json", None)

    if modo in ("referencia", "aceitar"):
        if atual_arq is not None and so != "banco":
            if so and base_arq is not None:
                novo = {k: v for k, v in base_arq.items() if not (k == so or k.startswith(so + "/"))}
                novo.update({k: v for k, v in atual_arq.items() if k == so or k.startswith(so + "/")})
                gravar_json("base-arquivos.json", novo)
            else:
                gravar_json("base-arquivos.json", atual_arq)
        if atual_db is not None and (so is None or so == "banco"):
            gravar_json("base-banco.json", atual_db)
        n_fech = len(anteriores)
        # Achados que continuam abertos depois de uma aceitação parcial voltam na próxima rodada (sem o "novo").
        gravar_json("achados.json", {} if so is None else
                    {k: v for k, v in anteriores.items()
                     if not (so == "banco" and k.startswith("db:")) and
                     not (so and so != "banco" and k.startswith("arq:") and
                          (v["alvo"] == so or v["alvo"].startswith(so + "/")))})
        with open(os.open(os.path.join(ESTADO, "aceites.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600),
                  "a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')}\t{modo}\t{so or 'tudo'}\t{n_fech} achado(s)\t"
                    f"{os.environ.get('SUDO_USER', os.environ.get('USER', '?'))}\t{motivo}\n")
        log(f"{modo}: referência gravada ({so or 'tudo'}); {n_fech} achado(s) fechado(s); motivo: {motivo or '-'}")
        if falhas:
            print("AVISO: " + "; ".join(f[1] for f in falhas), file=sys.stderr)
            return 1
        return 0

    if atual_arq is not None:
        if base_arq is None:
            gravar_json("base-arquivos.json", atual_arq)
            log(f"referência de arquivos criada ({len(atual_arq)} arquivos), sem alerta")
        else:
            abertos.update(comparar_arquivos(base_arq, atual_arq, dirs_www))
    if atual_db is not None:
        if base_db is None:
            gravar_json("base-banco.json", atual_db)
            log(f"referência do banco criada ({len(atual_db['usuarios'])} usuários), sem alerta")
        else:
            abertos.update(comparar_banco(base_db, atual_db))
    for tipo, desc in falhas:
        abertos[f"falha:{tipo}"] = {"sev": "CRITICO" if tipo in ("massa",) else "AVISO", "tipo": "falha",
                                    "alvo": tipo, "desc": desc}

    abertos = alertar(abertos, anteriores, ts)
    gravar_json("achados.json", abertos)
    resumo = {
        "rodada": ts, "quando": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts)),
        "segundos": round(time.monotonic() - inicio, 3),
        "arquivos": len(atual_arq or {}), "usuarios": len((atual_db or {}).get("usuarios", {})),
        "criticos": sum(1 for v in abertos.values() if v["sev"] == "CRITICO"),
        "avisos": sum(1 for v in abertos.values() if v["sev"] != "CRITICO"),
        "falhas": [f[0] for f in falhas],
    }
    gravar_json("estado.json", resumo)
    log(f"rodada: {resumo['arquivos']} arquivos, {resumo['usuarios']} usuários, {resumo['criticos']} crítico(s), "
        f"{resumo['avisos']} aviso(s), {resumo['segundos']} s")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
