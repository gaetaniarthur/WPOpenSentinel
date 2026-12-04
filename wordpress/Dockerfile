FROM wordpress:7.1.3-php8.3-fpm@sha256:0453b09f7e784650472ec8638bae0db8cace7d14f551f899503d3527c5b52fa3

ARG PHPREDIS_VERSION=6.3.0
ARG WPCLI_VERSION=2.12.0
# SHA-512 publicado em https://github.com/wp-cli/wp-cli/releases/download/v2.12.0/wp-cli-2.12.0.phar.sha512
ARG WPCLI_SHA512=be928f6b8ca1e8dfb9d2f4b75a13aa4aee0896f8a9a0a1c45cd5d2c98605e6172e6d014dda2e27f88c98befc16c040cbb2bd1bfa121510ea5cdf5f6a30fe8832

# Extensão redis via PECL; dependências de build removidas ao final
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends $PHPIZE_DEPS libfcgi-bin; \
    pecl install "redis-${PHPREDIS_VERSION}"; \
    docker-php-ext-enable redis; \
    apt-get purge -y --auto-remove $PHPIZE_DEPS; \
    rm -rf /var/lib/apt/lists/* /tmp/pear

# WP-CLI com checksum SHA-512 verificado
RUN set -eux; \
    curl -fsSL -o /usr/local/bin/wp \
      "https://github.com/wp-cli/wp-cli/releases/download/v${WPCLI_VERSION}/wp-cli-${WPCLI_VERSION}.phar"; \
    echo "${WPCLI_SHA512}  /usr/local/bin/wp" | sha512sum -c -; \
    chmod +x /usr/local/bin/wp

# zz-opcache-woso.ini carrega depois do opcache-recommended.ini da imagem oficial (ordem alfabética)
COPY php/zz-woso.ini php/zz-opcache-woso.ini /usr/local/etc/php/conf.d/
COPY fpm/zzz-woso.conf /usr/local/etc/php-fpm.d/zzz-woso.conf

# Opção A : os mu-plugins da WOSO NÃO entram mais na imagem. Ficam na "gaveta" do host (/srv/woso-config)
# e o woso-config-aplicar copia para o volume (wp-content/mu-plugins), com teste e volta automática. O entrypoint só
# prepara a pasta de log e segue para o docker-entrypoint.sh oficial.
COPY bin/woso-entrypoint.sh /usr/local/bin/
RUN chmod 755 /usr/local/bin/woso-entrypoint.sh
ENTRYPOINT ["woso-entrypoint.sh"]
# Definir ENTRYPOINT zera o CMD herdado; repete o da imagem oficial.
CMD ["php-fpm"]

# Falha o build se alguma extensão exigida não estiver ativa
RUN set -eux; \
    for ext in redis imagick intl gd zip mysqli exif bcmath sodium "Zend OPcache"; do \
      php -m | grep -qx "$ext" || { echo "extensão ausente: $ext"; exit 1; }; \
    done; \
    php-fpm -t
