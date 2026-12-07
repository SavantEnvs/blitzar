# syntax=docker/dockerfile:1.7
#
# Commit image for blitzar (SMALL form on the org base). Build from the repo root:
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile --build-arg COMMIT=$(git rev-parse HEAD) -t blitzar .
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# spdlog (logging), boost (stacktrace headers) and Catch2 v3 (upstream unit tests) from apt;
# upstream's Bazel WORKSPACE fetches them.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends libspdlog-dev libboost-dev libcatch2-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*

# CUDA 12.8 headers + static cudart: every upstream component is compiled as CUDA, even the CPU
# backend. Only the host-side pieces are needed (mayhem/build.sh compiles host-only, no nvcc), so this
# unpacks a pinned subset of NVIDIA's debian12 packages (sha256-checked) into a static prefix. The
# shared libraries are dropped (SPEC §6.2 item 19); no GPU or driver is needed at run time.
ARG CUDA_VER=12.8
RUN set -e; d=/opt/toolchains/deps/cuda-${CUDA_VER}; mkdir -p "$d/src" /tmp/cudadeb; cd /tmp/cudadeb; \
    B=https://developer.download.nvidia.com/compute/cuda/repos/debian12/x86_64; \
    printf '%s  %s\n' \
      873dbdfc3c1aa2806145c94ba75d058f658974ffa2366c4bba9190440bacece4 cuda-cccl-12-8_12.8.90-1_amd64.deb \
      92a3c8eda8d3a3a8f3de71e0acf4edb8be568b20792e5bf7618898a72ffd6d10 cuda-crt-12-8_12.8.93-1_amd64.deb \
      929554bc2f0831eefec4e212897d0cbb0db70cab75c5eeadd2a4a43e7d7ffb68 cuda-cudart-12-8_12.8.90-1_amd64.deb \
      b9e927a530535631f789098080e5e59bcc3bc2ac368d7c7af51ea4fbfe8ad7eb cuda-cudart-dev-12-8_12.8.90-1_amd64.deb \
      5ffbd709ee3ed8dee4d82a07de6c789efd4b37c3b23e72f59e0c519c1701a692 cuda-driver-dev-12-8_12.8.90-1_amd64.deb \
      ae205ddcfec808a265bccf4691973deca1be84d026d86949787e83109926cb7f libcurand-dev-12-8_10.3.9.90-1_amd64.deb \
      > SHA256SUMS; \
    for f in $(awk '{print $2}' SHA256SUMS); do curl -fsSLO "$B/$f"; done; sha256sum -c SHA256SUMS; \
    cp SHA256SUMS "$d/src/"; \
    for f in *.deb; do dpkg-deb -x "$f" x; done; \
    cp -a x/usr/local/cuda-${CUDA_VER}/targets/x86_64-linux/include "$d/include"; \
    cp -a x/usr/local/cuda-${CUDA_VER}/targets/x86_64-linux/lib "$d/lib"; \
    find "$d/lib" -name '*.so*' -delete; rm -f "$d/lib/libcurand_static.a"; \
    mkdir -p "$d/bin"; ln -s lib "$d/lib64"; \
    cd / && rm -rf /tmp/cudadeb && chmod -R a+rX "$d"
ENV CUDA_PATH=/opt/toolchains/deps/cuda-12.8

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
