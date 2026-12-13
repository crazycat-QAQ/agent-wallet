FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS build
WORKDIR /src
COPY walletd/go.mod walletd/go.sum ./
ENV GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
COPY walletd/cmd ./cmd
COPY walletd/internal ./internal
COPY walletd/migrations ./migrations
ARG TARGETARCH
ARG REVISION=unknown
ARG VERSION
ARG DIRTY=unknown
ARG BUILD_TIME=unknown
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    meta=github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/buildinfo && \
    GOOS=linux GOARCH=$TARGETARCH go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-X $meta.commit=$REVISION -X $meta.dirty=$DIRTY -X $meta.buildTime=$BUILD_TIME ${VERSION:+-X $meta.version=$VERSION}" \
    -o /out/walletd ./cmd/walletd
RUN install -d -m 0700 -o 31001 -g 31003 /out/state

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/walletd /usr/local/bin/walletd
COPY --from=build --chown=31001:31003 /out/state /var/lib/walletd
COPY LICENSE walletd/THIRD_PARTY_NOTICES.md /usr/share/doc/walletd/
USER 31001:31003
ENTRYPOINT ["/usr/local/bin/walletd"]
CMD ["run", "--config", "/etc/walletd/config.json"]
