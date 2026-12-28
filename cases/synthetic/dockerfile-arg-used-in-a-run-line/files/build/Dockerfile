ARG TARGETARCH
ARG AUGER_VERSION=2.7.4

FROM scratch AS archive-amd64
ARG AUGER_VERSION
ADD --checksum=sha256:d7ba23e2537be692c289d5f486e14dcbd84e9428e81d82976c0c6c7bd41ffd52 https://github.com/acme-example/auger/releases/download/v${AUGER_VERSION}/auger-${AUGER_VERSION}-linux-x64.tar.gz /auger.tar.gz

FROM scratch AS archive-arm64
ARG AUGER_VERSION
ADD --checksum=sha256:b866e48e50ba4aeb2a600e9cf0cb70f61e77e07bfa0c36406c8236244e394752 https://github.com/acme-example/auger/releases/download/v${AUGER_VERSION}/auger-${AUGER_VERSION}-linux-arm64.tar.gz /auger.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
ARG AUGER_VERSION
RUN echo "auger ${AUGER_VERSION}" > /etc/foundry-tools
COPY --from=archive /auger.tar.gz /opt/
RUN tar -xzf /opt/auger.tar.gz -C /usr/local/bin && rm /opt/auger.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/auger"]
