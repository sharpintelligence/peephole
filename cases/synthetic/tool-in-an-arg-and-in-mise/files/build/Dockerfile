ARG TARGETARCH
ARG SPINDLE_VERSION=5.3.2

FROM scratch AS archive-amd64
ARG SPINDLE_VERSION
ADD --checksum=sha256:2860bd5021fb30290f177d6787edf7c67faeba9a12abbfda2b2e355d642a9006 https://github.com/acme-example/spindle/releases/download/v${SPINDLE_VERSION}/spindle-${SPINDLE_VERSION}-linux-x64.tar.gz /spindle.tar.gz

FROM scratch AS archive-arm64
ARG SPINDLE_VERSION
ADD --checksum=sha256:807431dd6d3e27b0054d4924874c713c212d5c3d4925269aa9472e4c9d805865 https://github.com/acme-example/spindle/releases/download/v${SPINDLE_VERSION}/spindle-${SPINDLE_VERSION}-linux-arm64.tar.gz /spindle.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
COPY --from=archive /spindle.tar.gz /opt/
RUN tar -xzf /opt/spindle.tar.gz -C /usr/local/bin && rm /opt/spindle.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/spindle"]
