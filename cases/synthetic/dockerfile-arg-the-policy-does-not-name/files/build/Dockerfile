ARG TARGETARCH
ARG AWL_VERSION=1.0.4

FROM scratch AS archive-amd64
ARG AWL_VERSION
ADD --checksum=sha256:d6317bb25c22ba1a537ea5e109da36aaea2d11ad983d09ab86b3cee9fd74be89 https://github.com/acme-example/awl/releases/download/v${AWL_VERSION}/awl-${AWL_VERSION}-linux-x64.tar.gz /awl.tar.gz

FROM scratch AS archive-arm64
ARG AWL_VERSION
ADD --checksum=sha256:6d02b6af034ef3830610ee936f1f768f4898df74d521145eed0f6bde2f5dfc72 https://github.com/acme-example/awl/releases/download/v${AWL_VERSION}/awl-${AWL_VERSION}-linux-arm64.tar.gz /awl.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
COPY --from=archive /awl.tar.gz /opt/
RUN tar -xzf /opt/awl.tar.gz -C /usr/local/bin && rm /opt/awl.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/awl"]
