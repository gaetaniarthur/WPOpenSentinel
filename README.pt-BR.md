# WO OpenSentinel

[English](README.md) · [Manual de operação](docs/manual.md)

O nginx controla o acesso ao login. No host, o banidor aplica bloqueios e o vigia monitora mudanças em arquivos e no banco. O WordPress cuida da autenticação em duas etapas, das sessões, da auditoria e do painel Segurança. Código aberto sob GPL-2.0-ou-posterior, sem assinatura.

## Experimentar localmente

Com Docker Compose, Bash, curl e OpenSSL disponíveis, rode na raiz do repositório:

```sh
bash testes/lab-guarda/subir.sh
```

O laboratório abre em http://localhost:8088. O script gera o endereço de login e as credenciais em `testes/lab-guarda/.env`. A instalação do AIOS gratuito permite testar os dois modos de login. Para remover o laboratório e seus volumes, execute `bash testes/lab-guarda/descer.sh`.

## Instalação em Linux

1. Copie os quatro arquivos de `wordpress/mu-plugins/` para `wp-content/mu-plugins/`, com dono root. Monte o volume de logs em `/var/log/woso`, como no Compose do laboratório.
2. Adapte o servidor virtual completo de `nginx/default.conf` ao proxy, ao PHP-FPM e ao cache da instalação. Monte os dois snippets estáticos e os gerados pelo host. Providencie o agendamento do WP-Cron se o acesso externo estiver bloqueado.
3. Instale a árvore `host/` nos caminhos correspondentes do Linux. Defina `PROJETO` em `/etc/default/woso-autoheal`, com dono root. O envio de alertas usa um programa local `woso-enviar-alerta [-p grupo] assunto`, que lê o corpo pela entrada padrão e retorna zero ao entregar. Transporte e destinatários são definidos pelo operador. O vigia delega a verificação de `wp-config.php` a um monitor externo.
4. Substitua o projeto de exemplo `example` no logrotate, no relatório de saída e no localizador do volume em `alerta.py`. Ajuste o domínio próprio em `alerta.py`, os nomes locais proibidos em `woso-guarda.php` e, caso importe bloqueios do AIOS, o prefixo de tabelas em `banidor.py`.
5. Confira as redes de proxy, as listas da Cloudflare, a sub-rede de verificação no firewall e `WOSO_SAIDA_REDE` no firewall e no serviço de alertas. As regras afetam o tráfego do Docker no host. Gere segredos com `woso-guarda-segredos --instalar --slug <endereco-privado>`, valide com `nginx -t` e crie a referência em um site íntegro com `woso-sentinela --referencia` antes de habilitar a vigilância periódica.

## Testes

```sh
bash testes/guarda/rodar.sh
bash testes/sentinela/rodar.sh
bash testes/saida/rodar.sh
```

Os testes de integração em `testes/lab-guarda/` exercitam o login, o painel, o nginx, as requisições de saída e o QR. Os cabeçalhos indicam os pré-requisitos, inclusive plugins externos usados por alguns cenários. Para a operação diária, consulte o [manual](docs/manual.md).
