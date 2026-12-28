ARG TARGETARCH
ARG SPINDLE_VERSION=5.3.3

FROM scratch AS archive-amd64
ARG SPINDLE_VERSION
ADD --checksum=sha256:f0af00f4e40d4aa1d7247364db549691fea94db6c13b076b53cf3807e3100523 https://github.com/acme-example/spindle/releases/download/v${SPINDLE_VERSION}/spindle-${SPINDLE_VERSION}-linux-x64.tar.gz /spindle.tar.gz

FROM scratch AS archive-arm64
ARG SPINDLE_VERSION
ADD --checksum=sha256:f8ae2e115c3637cc903d8541fa1570eee5deb71c5dcf8a4f9995f4cb79775ebb https://github.com/acme-example/spindle/releases/download/v${SPINDLE_VERSION}/spindle-${SPINDLE_VERSION}-linux-arm64.tar.gz /spindle.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
COPY --from=archive /spindle.tar.gz /opt/
RUN tar -xzf /opt/spindle.tar.gz -C /usr/local/bin && rm /opt/spindle.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/spindle"]
