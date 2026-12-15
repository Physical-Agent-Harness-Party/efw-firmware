FROM efw-rk3588:22.04
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-pycryptodome && rm -rf /var/lib/apt/lists/*
USER builder
