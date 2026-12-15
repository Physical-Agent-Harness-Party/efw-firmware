FROM efw-dice-p11:1
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3-cryptography python3-pycryptodome python3-yaml python3-pyelftools && rm -rf /var/lib/apt/lists/*
USER builder
