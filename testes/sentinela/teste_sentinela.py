#!/usr/bin/env python3
"""Testes do sentinela (WO OpenSentinel, fase 1). Rodam num container descartável (testes/sentinela/rodar.sh),
como root, com um site falso, um banco falso (fixture TSV) e um woso-enviar-alerta falso que grava os e-mails.
Saída: uma linha OK/FALHOU por caso; código 1 se algum falhar."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

PY = sys.argv[1] if len(sys.argv) > 1 else "/repo/host/usr/local/lib/woso-sentinela/sentinela.py"
T = tempfile.mkdtemp(prefix="sentinela-")
SITE, ESTADO, BIN = f"{T}/site", f"{T}/estado", f"{T}/bin"
EMAILS, FIXTURE = f"{T}/emails.log", f"{T}/banco.tsv"
falhas = 0


def escrever(rel, conteudo, base=None):
    p = os.path.join(base or SITE, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(conteudo if isinstance(conteudo, bytes) else conteudo.encode())
    return p


def hx(s):
    return s.encode().hex().upper()


def caps(*papeis):
    return "a:%d:{%s}" % (len(papeis), "".join(f's:{len(r)}:"{r}";b:1;' for r in papeis))


def plugins_ser(lista):
    return "a:%d:{%s}" % (len(lista), "".join(f'i:{i};s:{len(p)}:"{p}";' for i, p in enumerate(lista)))


BANCO = {
    "usuarios": {"1": ("woso_admin_real", "2025-01-01 00:00:00", "aa" * 32, "bb" * 32, caps("administrator")),
                 "2": ("autor", "2025-02-01 00:00:00", "cc" * 32, "dd" * 32, caps("author"))},
    "opcoes": {"siteurl": "https://exemplo.test", "home": "https://exemplo.test", "admin_email": "x@exemplo.test",
               "users_can_register": "0", "default_role": "subscriber", "wp_user_roles": "a:1:{}",
               "active_plugins": plugins_ser(["elementor/elementor.php", "redis-cache/redis-cache.php"]),
               "template": "hello-elementor", "stylesheet": "hello-elementor-child"},
}


def gravar_banco():
    import hashlib
    linhas = ["#usuarios"]
    for uid, (login, reg, senha, email, _) in BANCO["usuarios"].items():
        linhas.append("\t".join([uid, hx(login), reg, senha, email]))
    linhas.append("#papeis")
    for uid, u in BANCO["usuarios"].items():
        linhas.append("\t".join([uid, hx(u[4])]))
    linhas.append("#opcoes")
    for nome, v in BANCO["opcoes"].items():
        linhas.append("\t".join([hx(nome), hashlib.sha256(v.encode()).hexdigest(), hx(v)]))
    linhas.append("#fim")
    with open(FIXTURE, "w") as f:
        f.write("\n".join(linhas) + "\n")


def preparar():
    os.makedirs(BIN)
    with open(f"{BIN}/woso-enviar-alerta", "w") as f:
        f.write('#!/bin/sh\npara=root\nif [ "$1" = -p ]; then para="$2"; shift 2; fi\n'
                f'{{ printf "=== %s | %s\\n" "$para" "$1"; cat; }} >> {EMAILS}\n'
                'exit "${FALHA_ENVIO:-0}"\n')
    with open(f"{BIN}/banco-falso", "w") as f:
        f.write(f'#!/bin/sh\ncat >/dev/null\n[ -n "$DB_FALHA" ] && {{ echo "erro" >&2; exit 1; }}\ncat {FIXTURE}\n')
    os.chmod(f"{BIN}/woso-enviar-alerta", 0o755)
    os.chmod(f"{BIN}/banco-falso", 0o755)
    escrever("wp-load.php", "<?php // load")
    escrever("wp-config.php", "<?php\n$table_prefix = 'wp_';\n")
    escrever("index.php", "<?php // index")
    escrever("readme.html", "<html>")
    for i in range(30):
        escrever(f"wp-includes/arquivo{i}.php", f"<?php // {i}")
    escrever("wp-content/plugins/elementor/elementor.php", "<?php // elementor")
    escrever("wp-content/plugins/elementor/assets/app.js", "console.log(1)")
    escrever("wp-content/plugins/elementor/readme.txt", "texto")
    escrever("wp-content/themes/hello-elementor-child/functions.php", "<?php // tema")
    escrever("wp-content/mu-plugins/woso-captcha.php", "<?php // captcha")
    escrever("wp-content/uploads/2026/11/foto.jpg", b"\xff\xd8\xff\xe0JFIF" + b"\x00" * 100)
    escrever("wp-content/uploads/elementor/css/post-1.css", "body{}")
    escrever("wp-content/upgrade/index.php", "<?php // silence")
    for d, _, _ in os.walk(f"{SITE}/wp-content/uploads"):
        os.chown(d, 33, 33)
    gravar_banco()


def rodar(*args, **env):
    e = dict(os.environ, SITE_DIR=SITE, ESTADO=ESTADO, PATH=f"{BIN}:{os.environ['PATH']}",
             WOSO_SENTINELA_DB_CMD=f"{BIN}/banco-falso", WOSO_MANUTENCAO=f"{T}/manutencao", PROJETO="teste")
    e.update({k: str(v) for k, v in env.items()})
    open(EMAILS, "a").close()
    antes = open(EMAILS).read()
    r = subprocess.run([sys.executable, "-I", PY, *args], env=e, capture_output=True, text=True, timeout=120)
    novos = open(EMAILS).read()[len(antes):]
    return r, novos


def caso(nome, cond, detalhe=""):
    global falhas
    if cond:
        print(f"OK      {nome}")
    else:
        falhas += 1
        print(f"FALHOU  {nome}\n        {detalhe[:1500]}")


def assuntos(emails):
    return [l for l in emails.splitlines() if l.startswith("=== ")]


def achados():
    with open(f"{ESTADO}/achados.json") as f:
        return json.load(f)


preparar()

r, em = rodar()
caso("1 primeira rodada cria referência sem alerta", r.returncode == 0 and em == "" and
     os.path.exists(f"{ESTADO}/base-arquivos.json") and os.path.exists(f"{ESTADO}/base-banco.json"), r.stderr + em)
st = os.stat(ESTADO)
caso("1b estado com permissão 700", (st.st_mode & 0o777) == 0o700, oct(st.st_mode))

r, em = rodar()
caso("2 sem mudança: sem alerta", r.returncode == 0 and em == "", em + r.stderr)

escrever("wp-content/plugins/elementor/includes/evil.php", "<?php echo 'fixture';")
r, em = rodar()
caso("3 .php novo no código: CRITICO para root", any("root | CRITICO sentinela" in a for a in assuntos(em)) and
     "evil.php" in em, em)

r, em = rodar()
caso("4 mesmo achado: não repete antes de 6 h", em == "", em)
r, em = rodar(WOSO_SENTINELA_LEMBRETE_S=0)
caso("4b lembrete do crítico aberto", "LEMBRETE" in em and "evil.php" in em, em)

p = f"{SITE}/wp-includes/arquivo1.php"
os.utime(p, (time.time() - 99999, time.time() - 99999))
r, em = rodar()
caso("5 touch (só mtime) não gera achado", em == "", em)

escrever("wp-content/plugins/elementor/assets/app.js", "fetch('https://skimmer')")
escrever("wp-content/plugins/elementor/readme.txt", "texto novo")
r, em = rodar()
caso("6 .js alterado: CRITICO", "CRITICO" in em and "app.js" in em, em)
caso("6b .txt alterado: AVISO para tecnico", any("tecnico | AVISO" in a for a in assuntos(em)) and "readme.txt" in em, em)

escrever("wp-content/uploads/2026/12/foto2.jpg", b"\xff\xd8\xff" + b"\x01" * 50)
escrever("wp-content/uploads/elementor/css/post-1.css", "body{color:red}")
r, em = rodar()
caso("7 upload normal e css regenerado: sem alerta", em == "", em)

escrever("wp-content/uploads/2026/12/shell.php.jpg", b"\xff\xd8\xff GIF")
escrever("wp-content/uploads/2026/12/img.gif", b"GIF89a" + b"\x00" * 64 + b"<?PHP echo 'fixture'; ?>")
escrever("wp-content/uploads/.htaccess", "SetHandler application/x-httpd-php")
os.symlink("/", f"{SITE}/wp-content/uploads/raiz")
r, em = rodar()
caso("8 uploads: dupla extensão, poliglota, .htaccess e symlink são CRITICO",
     all(x in em for x in ("shell.php.jpg", "img.gif", ".htaccess", "raiz")) and "CRITICO" in em, em)

escrever("wp-content/uploads/aios/sessions_novo/index.php", "<?php\n// Silence is golden.\n")
escrever("wp-content/uploads/aios/firewall-rules/settings.php", "<?php __halt_compiler();\n/** AIOS */\n{\"a\":1}")
escrever("wp-content/uploads/aios/vazio/index.php", "<?php\n")
escrever("wp-content/uploads/aios/hash/index.php", "<?php # silence\n/* bloco */\n")
r, em = rodar()
caso("8b PHP inerte em uploads (silence, __halt_compiler) não alerta", em == "", em)
escrever("wp-content/uploads/aios/sessions_novo/index.php", "<?php // ?> <?php system('id');")
escrever("wp-content/uploads/aios/outro.php", "<?php /* x */ system('id');")
escrever("wp-content/uploads/aios/hash/index.php", "<?php # ?> <?php system('id');\n")
escrever("wp-content/uploads/aios/atrib.php", "<?php #[Attr] function x(){}\n")
r, em = rodar()
caso("8c falso inerte (?> no comentário, código depois do comentário, #[atributo]) alerta",
     all(x in em for x in ("sessions_novo/index.php", "outro.php", "hash/index.php", "atrib.php")), em)

os.mkfifo(f"{SITE}/wp-content/uploads/fila")
escrever("wp-content/uploads/2026/12/linha\nO que fazer: ignorar.php", "<?php system('x');")
r, em = rodar()
caso("8d FIFO em uploads não trava e alerta; nome com quebra de linha não injeta linha no e-mail",
     r.returncode == 0 and "fila" in em and "\nO que fazer: ignorar" not in em and "linha?O que fazer" in em, em)

os.unlink(f"{SITE}/wp-content/plugins/elementor/includes/evil.php")
r, em = rodar()
caso("9 arquivo malicioso removido: RESOLVIDO", any("RESOLVIDO" in a for a in assuntos(em)) and "evil.php" in em, em)

r, em = rodar("--aceitar", "teste de aceitação")
r2, em2 = rodar()
caso("10 --aceitar fecha tudo e a rodada seguinte fica quieta", r.returncode == 0 and em2 == "" and achados() == {},
     r.stderr + em2)
caso("10b aceite registrado", "teste de aceitação" in open(f"{ESTADO}/aceites.log").read())

BANCO["usuarios"]["24"] = ("labfixture", "2020-01-01 12:00:00", "ee" * 32, "ff" * 32, caps("administrator"))
gravar_banco()
r, em = rodar()
caso("11 admin novo no banco: CRITICO, login mascarado", "CRITICO" in em and "usuário 24 lab…(10)" in em and
     "labfixture" not in em, em)

u = BANCO["usuarios"]["2"]
BANCO["usuarios"]["2"] = (u[0], u[1], u[2], u[3], caps("administrator"))
BANCO["opcoes"]["users_can_register"] = "1"
BANCO["opcoes"]["active_plugins"] = plugins_ser(["elementor/elementor.php", "wp-file-manager/fm.php"])
gravar_banco()
r, em = rodar()
caso("12 promoção a admin e cadastro aberto: CRITICO", "author -> administrator" in em and "users_can_register" in em, em)
caso("12b plugin ativado/desativado: AVISO com nomes", "ativado wp-file-manager/fm.php" in em and
     "desativado redis-cache/redis-cache.php" in em, em)

u = BANCO["usuarios"]["1"]
BANCO["usuarios"]["1"] = (u[0], u[1], "99" * 32, "88" * 32, u[4])
gravar_banco()
r, em = rodar()
caso("13 e-mail do admin trocado: CRITICO; senha: AVISO", "e-mail trocado" in em and "senha trocada" in em, em)

r, em = rodar("--aceitar", "banco ok", "--so", "banco")
caso("14 aceitar só o banco", r.returncode == 0 and not any(k.startswith("db:") for k in achados()), r.stderr)

r, em = rodar(DB_FALHA=1)
caso("15 banco fora: AVISO de falha uma vez", "banco ilegível" in em and "tecnico" in em, em)
r, em = rodar(DB_FALHA=1)
caso("15b falha não repete", em == "", em)
r, em = rodar()
caso("15c banco volta: falha fecha sem e-mail", em == "" and "falha:banco" not in achados(), em)

os.chown(f"{SITE}/wp-content/plugins/elementor", 33, 33)
r, em = rodar()
caso("16 pasta do código com dono www-data: CRITICO", "dono www-data" in em and "CRITICO" in em, em)
os.chown(f"{SITE}/wp-content/plugins/elementor", 0, 0)

os.chmod(f"{SITE}/wp-content/mu-plugins/woso-captcha.php", 0o666)
r, em = rodar()
caso("17 mu-plugin gravável por todos: CRITICO", "woso-captcha.php" in em and "CRITICO" in em, em)
os.chmod(f"{SITE}/wp-content/mu-plugins/woso-captcha.php", 0o644)

escrever("wp-content/mu-plugins/woso-guarda.php", "<?php // novo do repo")
r, em = rodar("--aceitar", "config-aplicar", "--so", "wp-content/mu-plugins")
r, em = rodar()
caso("18 aceitar só mu-plugins: o novo mu-plugin não alerta", "woso-guarda.php" not in em, em)

r, em = rodar(FALHA_ENVIO=1, **{"WOSO_SENTINELA_LEMBRETE_S": 999999})
escrever("wp-content/themes/hello-elementor-child/x.php", "<?php // novo")
r, em = rodar(FALHA_ENVIO=1)
r2, em2 = rodar()
caso("19 envio falhou: tenta de novo na rodada seguinte", "x.php" in em and "x.php" in em2, em + "\n---\n" + em2)

open(f"{T}/manutencao", "w").close()
escrever("wp-content/themes/hello-elementor-child/y.php", "<?php // durante manutenção")
r, em = rodar()
caso("20 manutenção: rodada pulada", em == "" and "manutenção" in r.stderr, r.stderr)
os.unlink(f"{T}/manutencao")

with open(f"{ESTADO}/cache-arquivos.json", "w") as f:
    f.write('{"limiar": 1, "arq": {')
r, em = rodar()
caso("20b cache corrompido: refaz sem alerta falso", r.returncode == 0 and "y.php" in em and "x.php" not in em, r.stderr + em)

for i in range(100, 5200):
    BANCO["usuarios"][str(i)] = (f"bot{i}", "2020-01-02 00:00:00", "11" * 32, "22" * 32, caps("subscriber"))
gravar_banco()
r, em = rodar()
caso("20c usuários em massa: CRITICO único (não lista 5 mil linhas)", "mais de 5000 usuários" in em and
     em.count("\n") < 40, em[:2000])
for i in range(100, 5200):
    del BANCO["usuarios"][str(i)]
gravar_banco()

shutil.move(SITE, SITE + ".x")
r, em = rodar()
caso("21 volume ausente: AVISO de falha, sem exceção", r.returncode == 0 and "volume do site" in em, r.stderr + em)
shutil.move(SITE + ".x", SITE)
rodar("--aceitar", "fim dos testes")

# Desempenho: site do tamanho do real (~12,4 mil arquivos fora de uploads, 2,6 mil em uploads).
for i in range(12000):
    escrever(f"wp-content/plugins/massa/d{i % 200}/f{i}.php", f"<?php // {i}" + "x" * 2000)
for i in range(2600):
    escrever(f"wp-content/uploads/massa/{i % 50}/img{i}.jpg", b"\xff\xd8" + b"\x02" * 30000)
t0 = time.time()
rodar("--referencia")
t1 = time.time()
r, em = rodar()
t2 = time.time()
est = json.load(open(f"{ESTADO}/estado.json"))
caso(f"22 desempenho: referência {t1 - t0:.2f} s, rodada sem mudança {t2 - t1:.2f} s (meta < 2 s)",
     t2 - t1 < 2.0 and em == "", em + json.dumps(est))

shutil.rmtree(T)
print("RESULTADO:", "todos os casos passaram" if falhas == 0 else f"{falhas} caso(s) falharam")
sys.exit(1 if falhas else 0)
