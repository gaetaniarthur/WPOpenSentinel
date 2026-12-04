# WO OpenSentinel

[Português do Brasil](README.pt-BR.md) · [Operations manual (PT-BR)](docs/manual.md)

WordPress security with a login gate in nginx, a file and database watcher on the host, and an administration panel in WordPress. GPL-2.0-or-later, with no subscription or license key.

| Component | What it does |
| --- | --- |
| `wordpress/mu-plugins/` | Four must-use plugins handle login, TOTP and recovery codes, sessions, audit events, anonymous AJAX and outbound HTTP logging. The Security panel is in Brazilian Portuguese. |
| `nginx/` | Gates login, applies bans and rate limits, restricts PHP entry points and samples Content Security Policy reports. The full nginx configuration also contains page-cache rules. |
| `host/` | The ban service reads events and applies validated panel requests. The watcher checks file and database changes. Separate services monitor outbound traffic and DNS. |

## Try it locally

You need Docker Compose, Bash, curl and OpenSSL. From the root of this repository run:

```sh
bash testes/lab-guarda/subir.sh
```

Open http://localhost:8088. The lab generates its own login path and credentials and stores them in `testes/lab-guarda/.env`. It starts WordPress, nginx, MySQL and Redis and attempts to install the free All-In-One Security plugin to exercise coexistence. To remove the lab and its volumes, run `bash testes/lab-guarda/descer.sh`.

## Deploying the components

This distribution targets Linux, systemd, Docker Compose, nginx and PHP-FPM. The lab demonstrates the web stack. The host services need the following site-specific integration.

1. Install all four PHP files directly in `wp-content/mu-plugins/` with root ownership. The WordPress image does not copy them at build time. Mount the shared log volume at `/var/log/woso` as shown in the lab.
2. Review `nginx/default.conf` as a full virtual host. Set trusted proxy ranges, upstreams and the cache policy for your topology. Mount the two static snippets and the directory where the host generates gate and ban rules. Configure your host scheduler for WP-Cron if external cron requests are blocked.
3. Install the files under `host/usr/local/` and `host/etc/` at their corresponding Linux paths. Set `PROJETO` to your Compose project in the root-owned file `/etc/default/woso-autoheal`. Provide the external mail command `woso-enviar-alerta [-p recipient-group] subject` on the service PATH. It receives the message body on stdin and reports success with exit status zero. Supply your own mail transport, recipients and credentials. Monitoring of `wp-config.php` is delegated to a separate local monitor.
4. Review the installation-specific values below before enabling timers or applying the host firewall. Set up your proxy IP lists, generate local gate and TOTP encryption secrets using `woso-guarda-segredos --instalar --slug <private-path>`, and verify nginx with `nginx -t`. The host command documents gate rotation and login modes. Establish the watcher's initial baseline on a known-good installation with `woso-sentinela --referencia`.

| Installation value | Where to set it |
| --- | --- |
| Compose project, volumes and log paths | The example project is `example`. Adjust the volume in `host/etc/logrotate.d/woso-saida`, the report command `woso-saida-relatorio` (including its container-name suffix), and the volume lookup in `host/usr/local/lib/woso-saida/alerta.py`. The alert service accepts `WOSO_SAIDA_APP` as an explicit application log path. |
| Network | `WOSO_SAIDA_REDE` on the firewall and alert service selects the application subnet. Review the separate checker subnet in `docker-user-firewall.sh`, the public interfaces and the Cloudflare lists before applying host-wide Docker rules. |
| Local policy | Replace the example owned domain in `alerta.py` and the installation-specific entries in `NOMES_PROIBIDOS` in `woso-guarda.php`. Additional blocked names can be configured in the panel. |
| Database | The optional AIOS permanent-block importer in `banidor.py` assumes the WordPress table prefix `wp_`. Match this to the target database before importing. |

## Tests

```sh
bash testes/guarda/rodar.sh
bash testes/sentinela/rodar.sh
bash testes/saida/rodar.sh
```

These host-component suites use disposable containers. With the lab running, the scripts in `testes/lab-guarda/` exercise login, the panel, nginx, outbound requests and QR codes. Each script lists its prerequisites. Some integration cases also depend on third-party plugins or a separate performance plugin.

Contributions are welcome through issues and pull requests. For security reports use [private vulnerability reporting](SECURITY.md).
