ARG TARGETARCH
ARG GIMLET_VERSION=3.1.2

FROM scratch AS archive-amd64
ARG GIMLET_VERSION
ADD --checksum=sha256:ee6fe8992553d7051a0833c5822f534d865090586b0b81386749eeba51576129 https://dl.example.org/gimlet-${GIMLET_VERSION}-linux-x64.tar.gz /gimlet.tar.gz

FROM scratch AS archive-arm64
ARG GIMLET_VERSION
ADD --checksum=sha256:d8dc157c5b31389fb995c75339877ed22f0e78fb328d256913a116f439a45dfd https://dl.example.org/gimlet-${GIMLET_VERSION}-linux-arm64.tar.gz /gimlet.tar.gz

FROM archive-${TARGETARCH} AS archive

FROM ghcr.io/acme-example/foundry-base:4.1.0@sha256:c3b4c6cf4f4db9964959f7dbe580fdd7ce423c2422de4658b9244bef81951339
COPY --from=archive /gimlet.tar.gz /opt/
RUN tar -xzf /opt/gimlet.tar.gz -C /usr/local/bin && rm /opt/gimlet.tar.gz
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gimlet"]
