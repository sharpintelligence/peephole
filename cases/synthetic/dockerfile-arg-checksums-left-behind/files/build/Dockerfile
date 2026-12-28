ARG TARGETARCH
ARG AUGER_VERSION=2.7.4

FROM scratch AS archive-amd64
ARG AUGER_VERSION
ADD --checksum=sha256:6b2c391144f2354fccb909f60e962cf4ef931183d674e5562e2f9d408fb90437 https://github.com/acme-example/auger/releases/download/v${AUGER_VERSION}/auger-${AUGER_VERSION}-linux-x64.tar.gz /auger.tar.gz

FROM scratch AS archive-arm64
ARG AUGER_VERSION
ADD --checksum=sha256:851db094e74de04ca1eb5bf28c8cd02e715a70d2dd6bc9bdb477f119d0d3bab3 https://github.com/acme-example/auger/releases/download/v${AUGER_VERSION}/auger-${AUGER_VERSION}-linux-arm64.tar.gz /auger.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
COPY --from=archive /auger.tar.gz /opt/
RUN tar -xzf /opt/auger.tar.gz -C /usr/local/bin && rm /opt/auger.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/auger"]
