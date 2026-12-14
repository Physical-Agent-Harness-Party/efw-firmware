FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bc bison build-essential bzip2 ca-certificates cpio cryptsetup-bin curl \
    device-tree-compiler dosfstools e2fsprogs fakeroot file flex gawk gettext \
    git git-lfs gzip kmod libelf-dev libgmp-dev libmpc-dev libncurses-dev \
    libssl-dev locales lz4 lzop mtools openssl patch patchelf pkg-config \
    python-is-python3 python3 python3-pyelftools rsync sed squashfs-tools \
    tar time unzip util-linux wget xxd xz-utils zip zlib1g-dev zstd \
    && rm -rf /var/lib/apt/lists/*
ARG BUILD_UID=1000
ARG BUILD_GID=1000
RUN groupadd -g "$BUILD_GID" builder && useradd -m -u "$BUILD_UID" -g builder builder
USER builder
WORKDIR /src
