# syntax=docker/dockerfile:1.20.0@sha256:26147acbda4f14c5add9946e2fd2ed543fc402884fd75146bd342a7f6271dc1d
# Multi-stage build. Ships pharosd, pharos-beacon, and the read-only pharos CLI.
# Full (non-slim) toolchain: pharosd's OIDC stack pulls ring (rustls), which
# needs a C compiler. The runtime image stays slim — ring links statically and
# rustls uses bundled roots, so no system OpenSSL at build or runtime.

FROM rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS build
ARG GIT_COMMIT=dev
WORKDIR /src
COPY . .
RUN GIT_COMMIT="${GIT_COMMIT}" cargo build --release --locked -p pharosd -p pharos-beacon -p pharos-cli \
    && strip target/release/pharosd target/release/pharos-beacon target/release/pharos

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG DEBIAN_SNAPSHOT=20261220T060000Z
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
# git: the beacon shells out to it for commits-behind (rev-list HEAD..@{u}).
# restic: optional PHAROS_BACKUP_MODE=restic collector; no credentials are
# baked into the image.
# openssh-client: restic's sftp: backend runs the external ssh program.
# iputils-ping: the fixed presence signal for beaconless host probes. Debian ships
# it with cap_net_raw=ep, and the kernel refuses to exec that under cap_drop: ALL,
# so the capability is removed. Ping then uses an unprivileged ICMP socket, which
# Docker's ping_group_range allows on a bridge network.
# The runtime base image is pinned by digest. Package indexes are pinned to a
# separate immutable snapshot; those pins need not share a date.
# The snapshot follows DLA-4845-1 (2026-10-20). Pin ca-certificates to the
# release removing emSign ECC Root CA - G3 and Comodo AAA Services root. It also carries
# libbrotli1 1.0.9-2+deb12u1 and libssl3/openssl 3.0.22-1~deb12u2; the base image ships
# none of them, so apt takes those from this snapshot without a pin.
# PHAROS-362: the base is the 2026-11-24 bookworm-slim (debuerreotype 865e49bb),
# which already ships the fixed apt 2.6.2 (CVE-2026-109518), so no vulnerable apt
# runs here. Packages the base still ships unfixed (util-linux, glibc, PAM, zstd,
# zlib) are upgraded from the same immutable snapshot, which keeps the result
# reproducible. HTTP with Check-Valid-Until: no does not stop a replay of older
# signed metadata; release.yml's candidate scan refuses an image that carries
# known fixed HIGH/CRITICAL findings, which limits but does not exclude that.
# PHAROS-358 release: snapshot 20261216T060000Z carries shadow 1:4.13.1+dfsg1-0+deb12u1
# (login, passwd; CVE-2026-150246, HIGH), first seen in debian-security 20261215T195315Z.
# PHAROS-369 release: snapshot 20261220T060000Z carries expat 2.5.0-1+deb12u6 (CVE-2026-113351,
# CVE-2026-115506, CVE-2026-117610, CVE-2026-118370, CVE-2026-137992; HIGH), first seen in
# debian-security 20261219T135308Z.
# Keep the explicit PCRE2 pin aligned with the refreshed snapshot. libexpat1 is not in the base image;
# the install below pins it to the fixed deb12u6 (and the earlier CVE-2025-59375, CVE-2026-77214). HTTP transport
# is safe here because apt verifies Debian's signed Release metadata and package
# hashes.
RUN printf '%s\n' \
      'Types: deb' \
      "URIs: http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" \
      'Suites: bookworm bookworm-updates' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      '' \
      'Types: deb' \
      "URIs: http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}" \
      'Suites: bookworm-security' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends git ca-certificates=20250419~deb12u2 iputils-ping \
      libpcre2-8-0=10.42-1+deb12u2 libexpat1=2.5.0-1+deb12u6 openssh-client restic \
    && setcap -r /usr/bin/ping \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 pharos
# /data owned by pharos so a named volume mounted here inherits writable
# ownership (PHAROS_DB persistence — set PHAROS_DB=/data/pharos.json).
RUN install -d -o pharos -g pharos /data
COPY --from=build /src/target/release/pharosd /usr/local/bin/pharosd
COPY --from=build /src/target/release/pharos-beacon /usr/local/bin/pharos-beacon
COPY --from=build /src/target/release/pharos /usr/local/bin/pharos
COPY --from=build /src/LICENSE /usr/share/licenses/pharos/LICENSE
COPY --chmod=0755 scripts/install-pharos-beacon-systemd.sh /usr/local/share/pharos/install-pharos-beacon-systemd.sh
USER pharos
ENV PHAROS_ADDR=0.0.0.0:8080 \
    RUST_LOG=info
EXPOSE 8080
# Role-aware container probe (PHAROS-203/204). The image is shared by two
# roles: `pharosd` (default entrypoint) and `pharos-beacon`. A beacon always
# carries PHAROS_URL, so that selects its own report-freshness check; anything
# else gets the daemon readiness probe, which refuses to guess a bind address
# and prints its reason. Both verdicts land in `docker inspect .State.Health`.
HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
    CMD if [ -n "${PHAROS_URL:-}" ]; then \
        exec /usr/local/bin/pharos-beacon healthcheck; \
    else \
        exec /usr/local/bin/pharosd healthcheck; \
    fi
ENTRYPOINT ["/usr/local/bin/pharosd"]
