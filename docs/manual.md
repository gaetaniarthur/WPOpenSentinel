# WP OpenSentinel

## Proxy reverso e cache

Antes de aplicar a configuração do nginx atrás de um proxy, crie no diretório montado em `/etc/nginx/snippets/` o arquivo `woso-proxies-confiaveis.conf`. Declare o endereço de conexão do proxy que higieniza o cabeçalho de IP do cliente, por exemplo `set_real_ip_from 192.0.2.10;`, substituindo o endereço de documentação pelo endereço real. Se o endereço do proxy mudar, atualize o snippet e valide a configuração. Verifique no log se o IP de uma visita de teste foi atribuído corretamente antes de habilitar limites por IP. As faixas da Cloudflare continuam no snippet próprio. O nginx respeita os cabeçalhos de cache do PHP e ignora o cache para cookies de sessão e carrinho do WooCommerce.

## As peças

| Onde | Peça | O que faz |
|---|---|---|
| nginx | portão do login | `/wp-login.php` responde 404 a quem não passou pelo endereço secreto (que grava um cookie) |
| nginx | bloqueios | lista de IPs bloqueados (geo, custo zero); faixas oficiais do Google e do Bing nunca bloqueadas |
| nginx | regras fixas | XML-RPC, enumeração de usuários, arquivos ocultos e de backup, PHP só nos pontos de entrada, readmes, wp-cron externo, limites por IP |
| nginx | regras do painel | consultas maliciosas, POST sem User-Agent, lista de User-Agents (desligadas por padrão) |
| host | `woso-banidor` (a cada 1 min) | lê o log do nginx e os eventos do PHP, bloqueia (login, 404, isca, spam), aplica os pedidos do painel, exporta o estado para o painel, baixa as faixas do Google e do Bing |
| host | `woso-sentinela` (a cada 5 min) | vigia arquivos do site e o banco (usuários, papéis, plugins ativos, opções críticas); CRITICO por e-mail até ser aceito no servidor |
| host | `woso-saida-alerta` (a cada 5 min) e firewall | saída do container: só 443/80 para fora; alerta em tempo real de destino estranho |
| host | `woso-guarda-segredos` | endereço secreto, cookie do portão, chave do 2FA, sal das sessões, modo do login, modo da lista de saída |
| PHP | `woso-guarda.php` | login (Turnstile, isca, nomes proibidos, 2FA com QR code e códigos de emergência), sessão, auditoria, lista de saída por plugin, coletor da CSP, opções do painel |
| PHP | `woso-guarda-painel.php` | painel Segurança |

## Dia a dia: o painel Segurança

Menu **Segurança** no admin, 11 seções. A edição vem **travada**: digite o código do app autenticador na barra do topo
e ela fica liberada por 10 minutos ("Travar agora" encerra antes). Cinco códigos errados travam por 15 minutos e
avisam por e-mail.

- **Visão geral:** nota de proteção (0 a 100) e recomendações, cada uma com o botão para a seção que resolve.
- **Login:** endereço secreto (mascarado, com "Mostrar" e "Copiar"), trocar o cookie do portão, tentativas e tempo de
  bloqueio, nomes proibidos, Turnstile e isca por tela, mensagem genérica e duração da sessão.
- **Usuários e sessões:** 2FA de cada um, quem está logado (IP, navegador, até quando) com "Encerrar", contas que
  merecem atenção, senha mínima, senhas de aplicativo e aprovação de cadastro.
- **Bloqueios de IP:** bloqueados agora (filtro e desbloqueio em lote), bloquear um IP, liberados e limite de 404.
- **Firewall:** regras do nginx, REST só para logados, feeds, proteção contra cópia, versão escondida, modo manutenção
  e a lista do que fica sempre ligado.
- **Arquivos e banco:** vigia ("Conferir agora"), achados abertos e conferências do site.
- **Comentários:** isca, Turnstile, bloqueio de IP com spam e lixeira automática.
- **Ferramentas:** consulta de IP ou domínio (RDAP), teste de senha, exportar e importar a configuração, restaurar
  padrões.
- **Registros:** auditoria com filtro, pedidos ao servidor, 404 recentes e avisos da CSP.
- **Configurações:** e-mail a cada bloqueio, troca semanal do sal e "trocar agora", e o que só muda no servidor.
- **Equivalência AIOS:** cada recurso do AIOS e onde ficou aqui.

Etiqueta **site** = vale na hora. Etiqueta **servidor** = vira um pedido que o servidor valida (com limites fixos) e
aplica em até 1 minuto; o resultado aparece em Registros › Pedidos e chega por e-mail. Afrouxar qualquer proteção
avisa os dois destinatários de alerta.

**Login (desde a fase 5):** pelo endereço secreto. Na 1ª tela, usuário, senha e Turnstile (o gerenciador de senha
preenche normalmente). Com a senha certa vem uma 2ª tela só com o código do app (ou um código de emergência), como no
AIOS. A 2ª tela vale 5 minutos, só do mesmo IP, com no máximo 5 códigos errados; a sessão só é criada depois do código
certo.

**2FA:** Usuários › Verificação em duas etapas. "Gerar chave nova" pede o código atual e mostra o QR code e a chave
em texto; confirma-se com o código da conta nova. Os 8 códigos de emergência aparecem uma vez só.

## Só no servidor (de propósito)

Um invasor com sessão de admin não consegue: mudar o endereço secreto, trocar quem atende o login, mudar a lista de
saída, aceitar mudança de arquivo, mudar destinatários de alerta ou desligar o vigia.

```
sudo woso-banidor --listar | --estado | --banir IP [minutos] motivo | --desbanir IP
sudo woso-sentinela --listar | --aceitar "motivo" [--so prefixo|banco]
sudo woso-guarda-segredos --mostrar-slug | --novo-portao | --novo-sal | --modo aios|guarda | --saida relatorio|bloquear
wp woso-guarda estado | permitir_sem_2fa <id> (30 min, para o 1º 2FA de um admin novo)
journalctl -t woso-banidor -n 50   |   journalctl -t woso-sentinela -n 50
```

Arquivos: `/etc/woso-guarda/` (segredos, liberados, banidor.json), `/var/lib/woso-banidor/` (estado, faixas dos robôs),
volume `woso-logs` (guarda.log, guarda-pedidos.log, guarda-estado.json, csp.log), `snippets/` do nginx
(woso-banidos.geo, woso-robos.geo, woso-flag-*.geo, woso-ua.map, woso-guarda-*.map).

## Se algo der errado

- Login não abre: `woso-guarda-segredos --modo aios` e `wp plugin activate` do AIOS gratuito e do Premium voltam ao
  estado de antes da fase 5 (o 2FA do AIOS usa a semente antiga). Admin sem 2FA: `wp woso-guarda permitir_sem_2fa 1`.
- Regra do painel barrando gente: desligar em Firewall (ou, sem acesso ao painel, apagar a linha em
  `/etc/woso-guarda/banidor.json` e rodar `woso-banidor`).
- IP legítimo bloqueado: `woso-banidor --desbanir IP` e, se for fixo, liberar em Bloqueios › Liberados.

## Testes (laboratório local, `testes/`)

`lab-guarda/subir.sh` sobe WordPress + nginx + AIOS para testes locais. Baterias: `teste_painel.py` (57 casos, regras
valendo no nginx do lab), `teste_navegador.mjs` (Chrome real: formulários, chaves, confirmação, QR), `teste_nginx.sh`,
`teste_guarda.sh`, `teste_perfil_2fa.py`, `teste_fase5.sh`, `teste_csp.sh`, `teste_saida.sh`, `teste_fumaca.sh`
(Elementor e Rank Math), `teste_qr.mjs` (QR lido por leitor independente), `guarda/rodar.sh` (banidor, 74),
`sentinela/rodar.sh` e `saida/rodar.sh`.
