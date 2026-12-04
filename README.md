<div align="center">

# 🛡️ WP OpenSentinel

### WordPress security, from the login screen to the Linux host.

**nginx guards the login page. WordPress verifies the person signing in. A watcher on the host checks what changed in the files and database.**

[![License](https://img.shields.io/badge/license-GPL--2.0--or--later-2463a0)](LICENSE)
![WordPress](https://img.shields.io/badge/WordPress-MU_plugins-21759b)
![nginx](https://img.shields.io/badge/nginx-login_gate-009639)
![Linux](https://img.shields.io/badge/Linux-systemd-425466)
![Docker](https://img.shields.io/badge/lab-Docker_Compose-1769aa)

[Why](#overview) · [Architecture](#architecture) · [Features](#features) · [Try locally](#lab) · [Deploy](#deploy) · [Português](README.pt-BR.md)

</div>

<a id="overview"></a>

## 💡 Why a host-side watcher?

A watcher running inside WordPress depends on the application it monitors. With WP OpenSentinel, a Linux timer can check the files and database even when PHP stops serving requests. The administrator can review findings in WordPress, but accepting a new file baseline requires access to the host.

The code and test lab are available under the GPL. You can inspect how an IP gets blocked, how a recovery code is checked and what each scheduled service reads. No subscription is required.

<a id="architecture"></a>

## 🏗️ How the layers work together

```mermaid
flowchart TD
    V["Visitor"] --> N["nginx · login gate and IP rules"]
    N -->|Allowed request| W["WordPress · login, TOTP and admin panel"]
    N -->|Access log| B["Host · ban service"]
    W -->|Audit events and panel requests| B
    B -->|Validated rules| N
    B -->|Status for the panel| W
    D[("Site files and database")] -->|Periodic checks| S["Host · integrity watcher"]
    S -->|Findings| M["Local mail transport"]
    classDef edge fill:#e5f5ed,stroke:#25764b,color:#173c28
    classDef app fill:#e6f1fa,stroke:#267099,color:#17344a
    classDef host fill:#f4eef9,stroke:#795399,color:#432955
    class N edge
    class W app
    class B,S host
```

<a id="features"></a>

## 🧭 What each layer protects

| | Component | What the operator gets |
| --- | --- | --- |
| 🚪 | **nginx login gate** | A private entry address, a gate cookie, login rate limits and IP bans applied before PHP runs. |
| 🔑 | **WordPress account security** | TOTP with locally generated QR codes, recovery codes, session controls and optional Turnstile. |
| 📋 | **Security panel** | Recent events, IP decisions, current findings and time-limited editing after a second-factor check. The panel is in Brazilian Portuguese. |
| 🔎 | **File and database watcher** | Compares files, permissions, accounts, roles and selected options against a baseline. An operator on the host accepts expected changes. |
| 🌐 | **Outbound monitoring** | Correlates WordPress HTTP events with host network and DNS observations. A separate Docker firewall controls egress. |

The four must-use plugins live in [wordpress/mu-plugins](wordpress/mu-plugins/). The [nginx configuration](nginx/) includes page-cache rules. The [Linux services](host/) contain the ban service, watcher and network tools.

<a id="lab"></a>

## 🧪 Try it locally

You need Docker Compose, Bash, curl and OpenSSL. From the root of this repository run:

```sh
bash testes/lab-guarda/subir.sh
```

Open http://localhost:8088. The lab generates its own login path and credentials and stores them in `testes/lab-guarda/.env`. It starts WordPress, nginx, MySQL and Redis and attempts to install the free All-In-One Security plugin to exercise coexistence. To remove the lab and its volumes, run `bash testes/lab-guarda/descer.sh`.

<a id="deploy"></a>

## 🔧 Deploying the components

This distribution targets Linux, systemd, Docker Compose, nginx and PHP-FPM. The lab demonstrates the web stack. The host services need the following site-specific integration.

1. Install all four PHP files directly in `wp-content/mu-plugins/` with root ownership. The WordPress image does not copy them at build time. Mount the shared log volume at `/var/log/woso` as shown in the lab. Provision `csp.log` and `ajax-guarda.log` as files writable by the PHP worker while keeping the parent directory root-owned.
2. Review `nginx/default.conf` as a full virtual host. Set trusted proxy ranges, upstreams and the cache policy for your topology. Mount the two static snippets and the directory where the host generates gate and ban rules. Configure your host scheduler for WP-Cron if external cron requests are blocked.
3. Install the files under `host/usr/local/` and `host/etc/` at their corresponding Linux paths. Set `PROJETO` to your Compose project in the root-owned file `/etc/default/woso-autoheal`. Provide the external mail command `woso-enviar-alerta [-p recipient-group] subject` on the service PATH. It receives the message body on stdin and reports success with exit status zero. Supply your own mail transport, recipients and credentials. Monitoring of `wp-config.php` is delegated to a separate local monitor.
4. Review the installation-specific values below before enabling timers or applying the host firewall. Set up your proxy IP lists, generate local gate and TOTP encryption secrets using `woso-guarda-segredos --instalar --slug <private-path>`, and verify nginx with `nginx -t`. The host command documents gate rotation and login modes. Establish the watcher's initial baseline on a known-good installation with `woso-sentinela --referencia`.

| Installation value | Where to set it |
| --- | --- |
| Compose project, volumes and log paths | The example project is `example`. Adjust the volume in `host/etc/logrotate.d/woso-saida`, the report command `woso-saida-relatorio` (including its container-name suffix), and the volume lookup in `host/usr/local/lib/woso-saida/alerta.py`. The alert service accepts `WOSO_SAIDA_APP` as an explicit application log path. |
| Network | `WOSO_SAIDA_REDE` on the firewall and alert service selects the application subnet. Review the separate checker subnet in `docker-user-firewall.sh`, the public interfaces and the Cloudflare lists before applying host-wide Docker rules. |
| Local policy | Replace the example owned domain in `alerta.py` and the installation-specific entries in `NOMES_PROIBIDOS` in `woso-guarda.php`. Additional blocked names can be configured in the panel. |
| Database | The optional AIOS permanent-block importer in `banidor.py` assumes the WordPress table prefix `wp_`. Match this to the target database before importing. |

The reverse proxy must have an explicit trusted address in `/etc/nginx/snippets/woso-proxies-confiaveis.conf`. Use the actual proxy address with `set_real_ip_from` and verify client attribution before enabling IP limits.

## ✅ Run the tests

```sh
bash testes/guarda/rodar.sh
bash testes/sentinela/rodar.sh
bash testes/saida/rodar.sh
```

These host-component suites use disposable containers. With the lab running, the scripts in `testes/lab-guarda/` exercise login, the panel, nginx, outbound requests and QR codes. Each script lists its prerequisites. Some integration cases also depend on third-party plugins or a separate performance plugin.

## 🤝 Contributing

Reports from other hosting setups are welcome. Include the affected layer, software versions and relevant test results. Use synthetic site data in examples. The operator's guide covers the panel, login modes and host commands. [Operations manual (PT-BR)](docs/manual.md)

Please submit vulnerabilities privately. [Security policy](SECURITY.md)

## 📜 License

You can use, study, modify and redistribute WP OpenSentinel under GPL-2.0-or-later. [License text](LICENSE)
