ARG TARGETARCH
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
ADD --checksum=sha256:6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz /helm.tar.gz
ADD --checksum=sha256:cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61 https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.8.3/kustomize_v5.8.3_linux_amd64.tar.gz /kustomize.tar.gz

FROM scratch AS render-archives-arm64
ADD --checksum=sha256:4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637 https://get.helm.sh/helm-v4.3.3-linux-arm64.tar.gz /helm.tar.gz
ADD --checksum=sha256:9867b76482cfc6d25b546abc1d2b5a32bd137505aba640649b4b378f64f6d68f https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.8.3/kustomize_v5.8.3_linux_arm64.tar.gz /kustomize.tar.gz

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

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/peephole /usr/local/bin/peephole
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/peephole"]
