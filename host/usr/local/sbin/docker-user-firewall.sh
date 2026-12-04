#!/usr/bin/env bash
# Chain DOCKER-USER (IPv4 e IPv6). O Docker publica portas por fora do UFW (DNAT + FORWARD), então o filtro do que chega
# pela interface pública aos containers fica aqui, aplicado junto com o Docker (docker-user-firewall.service e
# ExecStartPost do docker.service). Idempotente: cada família é recriada inteira numa transação (iptables-restore
# --noflush), sem janela com a chain vazia.
#   - conexões já estabelecidas: passam;
#   - TCP 80/443 pela interface pública: só das faixas oficiais da Cloudflare (backlog 016; /etc/woso-cloudflare/ips-v4.txt
#     e ips-v6.txt, geradas pelo scripts/cloudflare-ips.py). Vale a porta original, de antes do DNAT (--ctorigdstport).
#     Com a flag do modo de emergência (/var/lib/woso-cloudflare/emergencia, do woso-cloudflare-emergencia), de qualquer
#     origem;
#   - todo o resto pela interface pública (8000, 6001, 6002, UDP 443...): descartado;
#   - rede woso-034 (verificador 034): só HTTPS e DNS para fora;
#   - observação passiva da saída (backlog 040, F2): conexões NOVAS da rede do app (WOSO_SAIDA_REDE, padrão 172.28.10.0/24)
#     para endereços públicos pela interface pública passam pela chain WOSO-SAIDA-LOG, que só REGISTRA (LOG com limite
#     de taxa: 60/min com rajada de 300, folga para o preload do WP Rocket; prefixo "woso-saida: ") e devolve (RETURN): nenhum veredito muda. Só IPv4: a rede do app não tem IPv6.
#   - filtro da saída (backlog 071, camada 2): depois do registro, a chain WOSO-SAIDA-FILTRO só deixa a rede
#     do app sair para a internet só em TCP 443 (desde a fase 5 do WP OpenSentinel: a 80 só servia às consultas
#     de IP do AIOS, que saiu; WOSO_SAIDA_PORTA80=1 reabre a 80); o resto (SMTP direto, SSH, mineração, shells reversos em portas altas, UDP) é registrado
#     ("woso-saida-bloq: ") e recusado na hora (REJECT, sem esperar timeout). Redes privadas e o DNS embutido do Docker
#     (que sai pelo host, não pela FORWARD) não passam aqui. Desligar: WOSO_SAIDA_FILTRO=0 e rodar este script.
# Lista ausente, vazia ou com linha inválida: 80/443 ficam fechados como o resto (falha fechada) e o script sai 1.
set -euo pipefail

LISTAS="${WOSO_CF_LISTAS:-/etc/woso-cloudflare}"
SAIDA_REDE="${WOSO_SAIDA_REDE:-172.28.10.0/24}"
SAIDA_FILTRO="${WOSO_SAIDA_FILTRO:-1}"
SAIDA_PORTA80="${WOSO_SAIDA_PORTA80:-0}"
FLAG_EMERGENCIA="${WOSO_CF_FLAG:-/var/lib/woso-cloudflare/emergencia}"
# Interface da rota padrão, detectada por família (revisão 2026-10, R-20): a do IPv6 pode não ser a do IPv4.
interface_padrao() {
  ip "$1" route show default | awk 'NR == 1 { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i+1); break } }'
}
IFACE4="$(interface_padrao -4)"
IFACE6="$(interface_padrao -6)"
[ -n "$IFACE4" ] && ip link show dev "$IFACE4" >/dev/null || { echo "Interface padrão IPv4 inválida" >&2; exit 1; }
if [ -z "$IFACE6" ]; then
  [ -z "$(ip -6 route show default)" ] || { echo "Rota padrão IPv6 sem interface" >&2; exit 1; }
  IFACE6="$IFACE4"
fi
ip link show dev "$IFACE6" >/dev/null || { echo "Interface padrão IPv6 inválida" >&2; exit 1; }

falhou=0
FAIXAS=()
carrega() {  # <família 4|6>: preenche FAIXAS; lista ausente ou inválida deixa FAIXAS vazio e marca falhou=1
  local arq="$LISTAS/ips-v$1.txt" re linhas
  if [ "$1" = 4 ]; then re='^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$'; else re='^[0-9a-f:]+/[0-9]{1,3}$'; fi
  FAIXAS=()
  linhas="$(grep -vE '^[[:space:]]*(#|$)' "$arq" 2>/dev/null | tr -d ' \t\r' || true)"
  if [ -z "$linhas" ] || grep -qvE "$re" <<<"$linhas"; then
    echo "Lista da Cloudflare ausente ou inválida: $arq (80/443 fechados em IPv$1)" >&2
    falhou=1
    return 0
  fi
  mapfile -t FAIXAS <<<"$linhas"
}

regras() {  # <família 4|6> <interface>: imprime a entrada do iptables-restore
  local p f
  echo '*filter'
  echo ':DOCKER-USER - [0:0]'
  echo ':WOSO-CF-ORIGEM - [0:0]'
  [ "$1" = 4 ] && echo ':WOSO-SAIDA-LOG - [0:0]' && echo ':WOSO-SAIDA-FILTRO - [0:0]'
  echo '-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
  if [ "$1" = 4 ]; then
    # Só registro: a chain termina sempre em RETURN e volta para a regra seguinte da DOCKER-USER.
    echo "-A DOCKER-USER -s $SAIDA_REDE -o $2 -m conntrack --ctstate NEW -j WOSO-SAIDA-LOG"
    # Filtro (camada 2 do 071): decide depois do registro; o que passa volta para a regra seguinte (RETURN).
    [ "$SAIDA_FILTRO" = 1 ] && echo "-A DOCKER-USER -s $SAIDA_REDE -o $2 -m conntrack --ctstate NEW -j WOSO-SAIDA-FILTRO"
  fi
  for p in 80 443; do
    if [ -e "$FLAG_EMERGENCIA" ]; then
      echo "-A DOCKER-USER -i $2 -p tcp -m conntrack --ctstate NEW --ctorigdstport $p -j RETURN"
    elif [ "${#FAIXAS[@]}" -gt 0 ]; then
      # -g: o RETURN da WOSO-CF-ORIGEM volta para a FORWARD (regras do Docker), como um RETURN aqui.
      echo "-A DOCKER-USER -i $2 -p tcp -m conntrack --ctstate NEW --ctorigdstport $p -g WOSO-CF-ORIGEM"
    fi
  done
  echo "-A DOCKER-USER -i $2 -j DROP"
  if [ "$1" = 4 ]; then
    # Verificador 034 (rede woso-034): só HTTPS e DNS para fora; o resto da rede é descartado.
    echo '-A DOCKER-USER -s 10.99.0.0/28 -p tcp -m tcp --dport 443 -j RETURN'
    echo '-A DOCKER-USER -s 10.99.0.0/28 -p udp -m udp --dport 53 -j RETURN'
    echo '-A DOCKER-USER -s 10.99.0.0/28 -p tcp -m tcp --dport 53 -j RETURN'
    echo '-A DOCKER-USER -s 10.99.0.0/28 -j DROP'
  fi
  echo '-A DOCKER-USER -j RETURN'
  for f in "${FAIXAS[@]}"; do echo "-A WOSO-CF-ORIGEM -s $f -j RETURN"; done
  echo '-A WOSO-CF-ORIGEM -j DROP'
  if [ "$1" = 4 ]; then
    for p in 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/3; do
      echo "-A WOSO-SAIDA-LOG -d $p -j RETURN"
    done
    echo '-A WOSO-SAIDA-LOG -m limit --limit 60/min --limit-burst 300 -j LOG --log-prefix "woso-saida: " --log-level 6'
    echo '-A WOSO-SAIDA-LOG -j RETURN'
    for p in 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
      echo "-A WOSO-SAIDA-FILTRO -d $p -j RETURN"
    done
    echo '-A WOSO-SAIDA-FILTRO -p tcp -m tcp --dport 443 -j RETURN'
    [ "$SAIDA_PORTA80" = 1 ] && echo '-A WOSO-SAIDA-FILTRO -p tcp -m tcp --dport 80 -j RETURN'
    echo '-A WOSO-SAIDA-FILTRO -m limit --limit 30/min --limit-burst 60 -j LOG --log-prefix "woso-saida-bloq: " --log-level 4'
    echo '-A WOSO-SAIDA-FILTRO -p tcp -j REJECT --reject-with tcp-reset'
    echo '-A WOSO-SAIDA-FILTRO -j REJECT --reject-with icmp-admin-prohibited'
  fi
  echo 'COMMIT'
}

aplica() {  # <família 4|6> <interface>
  local cmd=iptables-restore modo
  [ "$1" = 6 ] && cmd=ip6tables-restore
  carrega "$1"
  regras "$1" "$2" | "$cmd" --noflush
  if [ -e "$FLAG_EMERGENCIA" ]; then modo="80/443 de TODOS (modo de emergência)"
  elif [ "${#FAIXAS[@]}" -gt 0 ]; then modo="80/443 só da Cloudflare (${#FAIXAS[@]} faixas)"
  else modo="80/443 fechados (sem lista)"; fi
  echo "DOCKER-USER IPv$1 em $2: $modo"
}

aplica 4 "$IFACE4"
aplica 6 "$IFACE6"
exit "$falhou"
