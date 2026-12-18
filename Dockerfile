# Base images are pinned by digest as well as by tag: a tag can be pushed
# again with different content, a digest cannot. Dependabot updates both, so
# every change to what the image is built from arrives as a pull request.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/nginx-proxy ./cmd/nginx-proxy

# Minimal scratch image for running only the filtering socket proxy:
# docker build --target socket-proxy -t nginx-proxy-socket-proxy .
FROM scratch AS socket-proxy
ARG VERSION=dev
COPY --from=build /out/nginx-proxy /usr/local/bin/nginx-proxy
ENV NGINX_PROXY_VERSION=${VERSION} \
    DOCKER_HOST=unix:///tmp/docker.sock
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/nginx-proxy"]
CMD ["socket-proxy"]

FROM docker.io/library/nginx:1.31.11-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS proxy
ARG VERSION=dev
ENV NGINX_PROXY_VERSION=${VERSION} \
    DOCKER_HOST=unix:///tmp/docker.sock

RUN apk upgrade --no-cache \
    && rm -f /etc/nginx/conf.d/default.conf \
    && mkdir -p /etc/nginx/certs /etc/nginx/vhost.d /etc/nginx/htpasswd \
       /etc/nginx/toplevel.conf.d /etc/nginx/dhparam \
       /usr/share/nginx/html/errors /usr/share/nginx/html/.well-known/acme-challenge

COPY rootfs/ /
COPY --from=build /out/nginx-proxy /usr/local/bin/nginx-proxy

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/nginx-proxy"]
