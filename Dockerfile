# Challenge Mode, and the rest of netdoc-sim, packaged for hosts that are not
# Linux. The image is an execution layer and nothing else: it ships the same
# netdoc-sim the Linux packages do, and that binary builds its networks out of
# the same unprivileged user, network and mount namespaces it uses natively.
# There is no container simulation backend, no reduced-fidelity mode, and no
# second implementation to keep in step: macOS and Windows get a Linux kernel
# from Docker Desktop or Podman Machine, and the real simulator runs on it.
#
# Both binaries are built here from one source tree with one version string, so
# the netdoc the challenge runs is the netdoc the image tag names. The simulator
# finds it as the sibling of netdoc-sim (docs/simulation.md, "Which netdoc gets
# run"), which is why they share a directory and why nothing else named netdoc
# is on PATH.

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build

WORKDIR /src
# Dependencies first: the module graph changes far less often than the code, so
# an ordinary source edit does not re-download it.
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# TARGETARCH comes from the builder; the compile is a cross-compile from the
# build host's architecture, so no emulator runs the Go toolchain.
ARG TARGETARCH
# VERSION is what both binaries report. The release workflow passes the tag, so
# `netdoc -version` inside the image and the image tag are the same release.
# A local `docker build` with no --build-arg gets "dev", which is the truth
# about a local build and is what the recorded challenge result should say.
ARG VERSION=dev
# CGO_ENABLED=0 matches the release build, which is static, so this image runs
# the binary that ships. The image is Alpine, which uses musl and not glibc: musl
# does not read nsswitch.conf and takes names from /etc/hosts and resolv.conf, so
# the glibc NSS rules in docs/simulation.md do not apply here. -s -w matches the
# release build's flags.
ENV CGO_ENABLED=0 GOOS=linux
RUN GOARCH="$TARGETARCH" go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/netdoc . && \
    GOARCH="$TARGETARCH" go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/netdoc-sim ./cmd/netdoc-sim

FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# Two sets of tools, both required.
#
# The backend shells out to ip and nsenter always, and to tc and nft for netem
# and firewall faults; iproute2 6.6 or newer is what seeded netem loss needs.
# The rest is the challenge shell: a person is dropped into the broken node and
# told to reach for ping, dig, curl, ss, traceroute and nc, so an image without
# them would set a puzzle it does not let anyone solve. traceroute and the shell
# come from busybox, which is already here.
RUN apk add --no-cache \
        iproute2 \
        iproute2-tc \
        nftables \
        util-linux-misc \
        iputils-ping \
        bind-tools \
        curl \
        netcat-openbsd

COPY --from=build /out/netdoc /usr/bin/netdoc
COPY --from=build /out/netdoc-sim /usr/bin/netdoc-sim
COPY LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/licenses/netdoc/

# Unprivileged by default. A simulation needs no capability of its own: it
# creates a user namespace, and the kernel gives the process root over the
# namespaces it made and nothing else. Docker's default seccomp profile refuses
# clone(CLONE_NEWUSER) unless the container has CAP_SYS_ADMIN, so the Docker
# command in the docs adds that capability to unlock the filter. Running as this
# unprivileged user means the process cannot use the capability itself. See
# docs/simulation.md.
RUN adduser -D -u 1000 netdoc
USER netdoc
ENV HOME=/home/netdoc

# A result posted from this image has to be runnable by whoever reads it, and
# they may have no netdoc-sim at all. Override it with -e for another runtime.
ENV NETDOC_SIM_CHALLENGE_COMMAND="docker run --rm -it --cap-add SYS_ADMIN ghcr.io/heymaikol/netdoc-sim challenge"

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="netdoc-sim" \
      org.opencontainers.image.description="Network Doctor Challenge Mode and network simulator, on the real Linux namespace backend" \
      org.opencontainers.image.url="https://github.com/heymaikol/network-doctor" \
      org.opencontainers.image.source="https://github.com/heymaikol/network-doctor" \
      org.opencontainers.image.documentation="https://github.com/heymaikol/network-doctor/blob/main/docs/simulation.md#running-it-in-a-container" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# netdoc-sim owns the argument parsing, so everything after the image name is
# its own command line: `challenge`, `challenge -id V4-8F42C1 -json`, `run
# broken-dns`, `capabilities`. Bare `docker run IMAGE` plays a challenge.
ENTRYPOINT ["/usr/bin/netdoc-sim"]
CMD ["challenge"]
