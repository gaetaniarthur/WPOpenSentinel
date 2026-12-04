<div align="center">

# 🛡️ WP OpenSentinel

### Segurança para WordPress, da tela de login ao host Linux.

**O nginx guarda a entrada. O WordPress verifica quem está entrando. Um vigia no host confere o que mudou nos arquivos e no banco.**

[![Licença](https://img.shields.io/badge/licença-GPL--2.0--ou--posterior-2463a0)](LICENSE)
![WordPress](https://img.shields.io/badge/WordPress-MU_plugins-21759b)
![nginx](https://img.shields.io/badge/nginx-portão_de_login-009639)
![Linux](https://img.shields.io/badge/Linux-systemd-425466)
![Docker](https://img.shields.io/badge/lab-Docker_Compose-1769aa)

[Por quê](#visao) · [Arquitetura](#arquitetura) · [Recursos](#recursos) · [Laboratório](#lab) · [Instalação](#instalacao) · [English](README.md)

</div>

<a id="visao"></a>

## 💡 Por que vigiar o site a partir do host?

Um vigia instalado dentro do WordPress depende da aplicação que ele monitora. No WP OpenSentinel, um serviço do Linux continua conferindo arquivos e banco mesmo quando o PHP deixa de atender requisições. O administrador vê os achados pelo painel. Para aceitar uma alteração de arquivo como a nova referência, o operador precisa de acesso ao host.

O código e o laboratório estão disponíveis sob a GPL. Dá para conferir como o sistema decide um bloqueio de IP, como valida um código de emergência e quais registros cada serviço lê. O uso dispensa assinatura.

<a id="arquitetura"></a>

## 🏗️ Como as camadas trabalham juntas

```mermaid
flowchart TD
    V["Visitante"] --> N["nginx · portão de login e regras de IP"]
    N -->|Requisição permitida| W["WordPress · login, TOTP e painel"]
    N -->|Log de acesso| B["Host · banidor"]
    W -->|Eventos e pedidos do painel| B
    B -->|Regras validadas| N
    B -->|Estado para o painel| W
    D[("Arquivos e banco do site")] -->|Conferência periódica| S["Host · vigia de integridade"]
    S -->|Achados| M["Serviço local de e-mail"]
    classDef edge fill:#e5f5ed,stroke:#25764b,color:#173c28
    classDef app fill:#e6f1fa,stroke:#267099,color:#17344a
    classDef host fill:#f4eef9,stroke:#795399,color:#432955
    class N edge
    class W app
    class B,S host
```

<a id="recursos"></a>

## 🧭 O que cada camada protege

| | Componente | O que o operador pode fazer |
| --- | --- | --- |
| 🚪 | **Portão do nginx** | Definir o endereço privado de entrada, exigir o cookie do portão, limitar tentativas de login e aplicar bloqueios antes de chegar ao PHP. |
| 🔑 | **Contas do WordPress** | Configurar TOTP com QR gerado localmente, usar códigos de emergência, controlar sessões e habilitar o Turnstile. |
| 📋 | **Painel Segurança** | Consultar eventos, bloqueios e achados. A edição exige uma nova verificação de segundo fator e tem duração limitada. |
| 🔎 | **Vigia de arquivos e banco** | Comparar arquivos, permissões, contas, papéis e opções com uma referência conhecida. O operador aceita mudanças esperadas pelo host. |
| 🌐 | **Monitoramento de saída** | Cruzar os eventos HTTP do WordPress com registros de rede e DNS. O firewall do Docker controla as conexões de saída. |

Os quatro mu-plugins ficam em [wordpress/mu-plugins](wordpress/mu-plugins/). O [servidor virtual do nginx](nginx/) também contém regras de cache. Os [serviços do Linux](host/) incluem o banidor, o vigia e as ferramentas de rede.

<a id="lab"></a>

## 🧪 Experimentar localmente

Com Docker Compose, Bash, curl e OpenSSL disponíveis, rode na raiz do repositório:

```sh
bash testes/lab-guarda/subir.sh
```

O laboratório abre em http://localhost:8088. O script gera o endereço de login e as credenciais em `testes/lab-guarda/.env`. A instalação do AIOS gratuito permite testar os dois modos de login. Para remover o laboratório e seus volumes, execute `bash testes/lab-guarda/descer.sh`.

<a id="instalacao"></a>

## 🔧 Instalação em Linux

1. Copie os quatro arquivos de `wordpress/mu-plugins/` para `wp-content/mu-plugins/`, com dono root. Monte o volume de logs em `/var/log/woso`, como no Compose do laboratório. Prepare `csp.log` e `ajax-guarda.log` com permissão de escrita para o PHP e mantenha o diretório sob controle de root.
2. Adapte o servidor virtual completo de `nginx/default.conf` ao proxy, ao PHP-FPM e ao cache da instalação. Monte os dois snippets estáticos e os gerados pelo host. Providencie o agendamento do WP-Cron se o acesso externo estiver bloqueado.
3. Instale a árvore `host/` nos caminhos correspondentes do Linux. Defina `PROJETO` em `/etc/default/woso-autoheal`, com dono root. O envio de alertas usa um programa local `woso-enviar-alerta [-p grupo] assunto`, que lê o corpo pela entrada padrão e retorna zero ao entregar. Transporte e destinatários são definidos pelo operador. O vigia delega a verificação de `wp-config.php` a um monitor externo.
4. Substitua o projeto de exemplo `example` no logrotate, no relatório de saída e no localizador do volume em `alerta.py`. Ajuste o domínio próprio em `alerta.py`, os nomes locais proibidos em `woso-guarda.php` e, caso importe bloqueios do AIOS, o prefixo de tabelas em `banidor.py`.
5. Confira as redes de proxy, as listas da Cloudflare, a sub-rede de verificação no firewall e `WOSO_SAIDA_REDE` no firewall e no serviço de alertas. As regras afetam o tráfego do Docker no host. Gere segredos com `woso-guarda-segredos --instalar --slug <endereco-privado>`, valide com `nginx -t` e crie a referência em um site íntegro com `woso-sentinela --referencia` antes de habilitar a vigilância periódica.

Configure o endereço do proxy reverso com `set_real_ip_from` em `/etc/nginx/snippets/woso-proxies-confiaveis.conf`. Confira o IP de uma visita de teste antes de habilitar limites por IP.

## ✅ Rodar os testes

```sh
bash testes/guarda/rodar.sh
bash testes/sentinela/rodar.sh
bash testes/saida/rodar.sh
```

Os testes de integração em `testes/lab-guarda/` exercitam o login, o painel, o nginx, as requisições de saída e o QR. Os cabeçalhos indicam os pré-requisitos, inclusive plugins externos usados por alguns cenários. Para a operação diária, consulte o [manual](docs/manual.md).

## 🤝 Como contribuir

Relatos de outros ambientes de hospedagem ajudam a ampliar a cobertura. Inclua a camada afetada, as versões dos componentes e o resultado dos testes. Use dados fictícios nos exemplos. O manual detalha o painel, os modos de login e os comandos do host. [Manual de operação](docs/manual.md)

Envie relatos de vulnerabilidade pelo canal privado. [Política de segurança](SECURITY.md)

## 📜 Licença

Você pode usar, estudar, modificar e redistribuir o WP OpenSentinel sob a GPL-2.0-ou-posterior. [Texto da licença](LICENSE)
