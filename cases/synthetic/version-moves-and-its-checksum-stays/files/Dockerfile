FROM ghcr.io/acme-example/toolbox:v3.2.0@sha256:dd221319b058fd80bf9028981e5d9e892d6102c48eec8b71b97863739a176874

# renovate: datasource=github-releases depName=acme-example/lantern
ARG LANTERN_VERSION=1.8.3
# renovate: datasource=github-releases depName=acme-example/compass
ARG COMPASS_VERSION=0.14.0
ARG TARGETARCH

RUN apk add --no-cache ca-certificates tar

COPY services/catalog/ /srv/catalog/
RUN chown -R 10001:10001 /srv/catalog
RUN chmod -R go-w /srv/catalog
LABEL shop.catalog.owner="shop-team"
ENV CATALOG_HOME=/srv/catalog
RUN test -d /srv/catalog

COPY services/checkout/ /srv/checkout/
RUN chown -R 10001:10001 /srv/checkout
RUN chmod -R go-w /srv/checkout
LABEL shop.checkout.owner="shop-team"
ENV CHECKOUT_HOME=/srv/checkout
RUN test -d /srv/checkout

COPY services/ledger/ /srv/ledger/
RUN chown -R 10001:10001 /srv/ledger
RUN chmod -R go-w /srv/ledger
LABEL shop.ledger.owner="shop-team"
ENV LEDGER_HOME=/srv/ledger
RUN test -d /srv/ledger

COPY services/mailer/ /srv/mailer/
RUN chown -R 10001:10001 /srv/mailer
RUN chmod -R go-w /srv/mailer
LABEL shop.mailer.owner="shop-team"
ENV MAILER_HOME=/srv/mailer
RUN test -d /srv/mailer

COPY services/search/ /srv/search/
RUN chown -R 10001:10001 /srv/search
RUN chmod -R go-w /srv/search
LABEL shop.search.owner="shop-team"
ENV SEARCH_HOME=/srv/search
RUN test -d /srv/search

COPY services/stock/ /srv/stock/
RUN chown -R 10001:10001 /srv/stock
RUN chmod -R go-w /srv/stock
LABEL shop.stock.owner="shop-team"
ENV STOCK_HOME=/srv/stock
RUN test -d /srv/stock

FROM scratch AS downloads-amd64
ADD --checksum=sha256:b9243c35a424e99dfa45f9e3a5e9e5087289af29dd71f8e18b1d43c87e332d93 https://github.com/acme-example/compass/releases/download/v${COMPASS_VERSION}/compass_${COMPASS_VERSION}_linux_amd64.tar.gz /compass.tar.gz
ADD --checksum=sha256:d9d706dec9de1aee9655d2fa3dc3366638dc968f88bcb72d5f3bbabf0ca62abe https://github.com/acme-example/lantern/releases/download/v${LANTERN_VERSION}/lantern_${LANTERN_VERSION}_linux_amd64.tar.gz /lantern.tar.gz

FROM scratch AS downloads-arm64
ADD --checksum=sha256:8ee5f16af1ae601a61b930a0b7c04e6f5a4c90cff2a29b7ddd315a04b1de6102 https://github.com/acme-example/compass/releases/download/v${COMPASS_VERSION}/compass_${COMPASS_VERSION}_linux_arm64.tar.gz /compass.tar.gz
ADD --checksum=sha256:78a596f8d419a3fd7fc601efa63e7686a881de3419b3bd8ee901edea9496586b https://github.com/acme-example/lantern/releases/download/v${LANTERN_VERSION}/lantern_${LANTERN_VERSION}_linux_arm64.tar.gz /lantern.tar.gz

USER 10001
