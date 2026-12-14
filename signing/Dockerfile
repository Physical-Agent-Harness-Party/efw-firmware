FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    cpio cryptsetup-bin device-tree-compiler libstdc++6 openssl python3 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY owner.py /opt/efw-sign/owner.py
USER 65534:65534
ENV TMPDIR=/scratch/private
ENTRYPOINT ["/bin/sh", "-ec", "umask 077; mkdir -m 700 \"$TMPDIR\"; exec python3 -I /opt/efw-sign/owner.py \"$@\"", "efw-sign"]
