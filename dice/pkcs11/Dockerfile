FROM efw-rk3588:22.04
USER root
RUN apt-get update && apt-get install -y --no-install-recommends meson ninja-build && rm -rf /var/lib/apt/lists/*
COPY openssl-3.2.1.tar.gz pkcs11-provider-1.3.0.tar.gz /build/
WORKDIR /build
RUN echo '83c7329fe52c850677d75e5d0b0ca245309b97e8ecbcfdc1dfdc4ab9fac35b39  openssl-3.2.1.tar.gz' | sha256sum -c - && \
    tar xzf openssl-3.2.1.tar.gz && cd openssl-3.2.1 && \
    ./Configure --prefix=/opt/ssl --libdir=lib no-tests && make -j8 && make install_sw
ENV PATH=/opt/ssl/bin:$PATH LD_LIBRARY_PATH=/opt/ssl/lib PKG_CONFIG_PATH=/opt/ssl/lib/pkgconfig
RUN echo '0d1b21059cd21d159b1cad2082481ba6799fad42aa2465a5e80568448e651d71  pkcs11-provider-1.3.0.tar.gz' | sha256sum -c - && \
    tar xzf pkcs11-provider-1.3.0.tar.gz && cd pkcs11-provider-1.3.0 && \
    meson setup build && ninja -C build src/pkcs11.so && cp build/src/pkcs11.so /opt/ssl/lib/ossl-modules/
USER builder
WORKDIR /src
