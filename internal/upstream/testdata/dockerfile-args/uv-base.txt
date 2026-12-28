ARG TARGETARCH
ARG HELM_VERSION=4.3.3
ARG KUSTOMIZE_VERSION=5.8.3
ARG SYFT_VERSION=1.58.0
ARG GRYPE_VERSION=0.124.0
ARG UV_VERSION=0.13.5
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=
ARG COMMIT_TIME=
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
    -ldflags "-s -w \
    -X github.com/sharpintelligence/peephole/internal/buildinfo.version=$VERSION \
    -X github.com/sharpintelligence/peephole/internal/buildinfo.commit=$COMMIT \
    -X github.com/sharpintelligence/peephole/internal/buildinfo.commitTime=$COMMIT_TIME" \
    -o /out/peephole ./cmd/peephole

FROM scratch AS render-archives-amd64
ARG HELM_VERSION
ARG KUSTOMIZE_VERSION
ADD --checksum=sha256:6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 https://get.helm.sh/helm-v${HELM_VERSION}-linux-amd64.tar.gz /helm.tar.gz
ADD --checksum=sha256:cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61 https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv${KUSTOMIZE_VERSION}/kustomize_v${KUSTOMIZE_VERSION}_linux_amd64.tar.gz /kustomize.tar.gz

FROM scratch AS render-archives-arm64
ARG HELM_VERSION
ARG KUSTOMIZE_VERSION
ADD --checksum=sha256:4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637 https://get.helm.sh/helm-v${HELM_VERSION}-linux-arm64.tar.gz /helm.tar.gz
ADD --checksum=sha256:9867b76482cfc6d25b546abc1d2b5a32bd137505aba640649b4b378f64f6d68f https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv${KUSTOMIZE_VERSION}/kustomize_v${KUSTOMIZE_VERSION}_linux_arm64.tar.gz /kustomize.tar.gz

FROM render-archives-${TARGETARCH} AS render-archives

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS render-unpacked
COPY --from=render-archives / /archives/
RUN mkdir /out && tar -xzf /archives/helm.tar.gz -C /out --strip-components=1 && tar -xzf /archives/kustomize.tar.gz -C /out kustomize

FROM scratch AS render-tools
COPY --from=render-unpacked /out/helm /out/kustomize /

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS render-worker
COPY --from=render-tools / /usr/local/bin/
COPY --from=build /out/peephole /usr/local/bin/peephole
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/peephole", "render-worker"]

FROM scratch AS scanners-amd64
ARG SYFT_VERSION
ARG GRYPE_VERSION
ADD --checksum=sha256:8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz /syft.tar.gz
ADD --checksum=sha256:eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz /grype.tar.gz

FROM scratch AS scanners-arm64
ARG SYFT_VERSION
ARG GRYPE_VERSION
ADD --checksum=sha256:3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2 https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_arm64.tar.gz /syft.tar.gz
ADD --checksum=sha256:aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145 https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_arm64.tar.gz /grype.tar.gz

FROM scanners-${TARGETARCH} AS scanner-archives

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS scanners
COPY --from=scanner-archives / /archives/
RUN mkdir -p /out/scanners /out/work && tar -xzf /archives/syft.tar.gz -C /out/scanners syft && tar -xzf /archives/grype.tar.gz -C /out/scanners grype

FROM scratch AS scan-tools
COPY --from=scanners /out/scanners/ /

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS scan-worker
COPY --from=scanners /out/scanners/ /usr/local/bin/
COPY --from=scanners --chown=65532:65532 /out/work /work
COPY --from=build /out/peephole /usr/local/bin/peephole
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/peephole", "scan-worker", "--work-dir", "/work"]

FROM scratch AS lock-archives-amd64
ARG UV_VERSION
ADD --checksum=sha256:57ef9d9ccb01fb1bd998df995b0dd221b52f7d7841fbea93f2d4463bf61fb7a9 https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-musl.tar.gz /uv.tar.gz

FROM scratch AS lock-archives-arm64
ARG UV_VERSION
ADD --checksum=sha256:7906c79adb21c81abd559841ba76bb1d9af9d791acac7a041b2972e03ae16538 https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-aarch64-unknown-linux-musl.tar.gz /uv.tar.gz

FROM lock-archives-${TARGETARCH} AS lock-archives

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS lock-unpacked
COPY --from=lock-archives / /archives/
RUN mkdir /out && tar -xzf /archives/uv.tar.gz -C /out --strip-components=1

FROM scratch AS lock-tools
COPY --from=lock-unpacked /out/uv /

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/peephole /usr/local/bin/peephole
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/peephole"]
