# syntax=docker/dockerfile:1

# ---- build stage ----
FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build

# Pure-Go build (modernc.org/sqlite is cgo-free).
ENV CGO_ENABLED=0 \
    GOOS=linux

WORKDIR /src

# Dependencies are vendored (vendor/), so the build needs no network and
# compiles exactly the sources that were reviewed and committed.
COPY . .

# Honest version injection via ldflags.
ARG VERSION=dev
ARG COMMIT=unknown
ARG DATE=unknown

RUN go build \
        -mod=vendor \
        -trimpath \
        -ldflags "-s -w \
            -X github.com/Rake-Pro/go-proxy-manager/internal/version.Version=${VERSION} \
            -X github.com/Rake-Pro/go-proxy-manager/internal/version.Commit=${COMMIT} \
            -X github.com/Rake-Pro/go-proxy-manager/internal/version.Date=${DATE}" \
        -o /out/gpm \
        ./cmd/gpm

# ---- final stage ----
# Named so the build workflows can exclude it from the layer cache
# (no-cache-filters: final): the apk upgrade below is only worth anything if it
# actually runs on every build. A cached layer silently pins whatever package
# versions existed when the RUN line last changed, and the release gate then
# fails on a CVE the repos already fixed (libexpat 2.8.3-r0 -> 2.8.4-r0, v1.0.32).
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS final

# Non-root user, with fixed IDs and created BEFORE any package is installed.
# Data directories and secret files on existing installs are owned by 100:101,
# and a bind mount is matched by number, not by name. Without explicit IDs the
# user gets the next free ones, so a package that adds a system user of its own
# during the upgrade below shifts them (a build did exactly that: 101:102, and
# the process could no longer read its data).
RUN addgroup -S -g 101 gpm && adduser -S -u 100 -G gpm -H -h /data gpm

# Runtime deps: app shells out to git; certs/tz for TLS and timestamps.
# apk upgrade first: the base image is digest-pinned and its packages lag
# security patches published to the 3.24 repos (e.g. openssl CVE-2026-14456
# fixed in 3.5.8-r0 with no new base image release), and the release gate
# fails on known HIGH/CRITICAL CVEs in the final image.
RUN apk upgrade --no-cache && apk add --no-cache git ca-certificates tzdata

# Fails the build if the IDs ever differ from what existing installs rely on.
RUN test "$(id -u gpm):$(id -g gpm)" = "100:101"

# Config / git-repo data dir owned by the non-root user.
RUN mkdir -p /data/config && chown -R gpm:gpm /data
VOLUME /data

COPY --from=build /out/gpm /usr/local/bin/gpm

USER gpm
WORKDIR /data

# Admin port (default 8081) + proxy ports.
EXPOSE 80 443 8081

# Health endpoint on the admin port.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8081/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/gpm"]
