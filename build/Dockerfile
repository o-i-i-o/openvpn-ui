# Multi-stage build for the Rust OpenVPN-UI backend.
# Build from the repository root:
#   docker build --platform linux/amd64 -f build/Dockerfile -t local/openvpn-ui .
# or simply run build/build.sh.

ARG RUST_IMAGE=rust:1-alpine
ARG RUNTIME_IMAGE=alpine

FROM ${RUST_IMAGE} AS builder

RUN apk add --no-cache \
    build-base \
    perl \
    pkgconf

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
RUN cargo fetch --locked

COPY src ./src
COPY locales ./locales

RUN cargo build --release --locked --bin openvpn-ui

FROM ${RUNTIME_IMAGE}

LABEL maintainer="Mr.Philipp <d3vilh@github.com>"
LABEL version="0.10.0"
WORKDIR /opt
EXPOSE 8080/tcp

RUN apk add --no-cache \
    bash \
    easy-rsa \
    curl \
    jq \
    oath-toolkit-oathtool \
    openssl \
    qrencode \
 && chmod 755 /usr/share/easy-rsa/*

COPY --from=builder /src/target/release/openvpn-ui /opt/openvpn-ui/openvpn-ui
COPY views /opt/openvpn-ui/views
COPY static /opt/openvpn-ui/static
COPY locales /opt/openvpn-ui/locales
COPY conf /opt/openvpn-ui/conf

COPY build/assets/start.sh /opt/start.sh
COPY build/assets/generate_ca_and_server_certs.sh /opt/scripts/generate_ca_and_server_certs.sh
COPY build/assets/genclient.sh /opt/scripts/genclient.sh
COPY build/assets/revoke.sh /opt/scripts/revoke.sh
COPY build/assets/restart.sh /opt/scripts/restart.sh
COPY build/assets/rmcert.sh /opt/scripts/rmcert.sh
COPY build/assets/remove.sh /opt/scripts/remove.sh
COPY build/assets/renew.sh /opt/scripts/renew.sh
COPY build/assets/app.conf /opt/openvpn-ui/conf/app.conf
COPY build/assets/easyrsa-tools.lib /usr/share/easy-rsa/easyrsa-tools.lib

RUN chmod +x /opt/start.sh /opt/scripts/*.sh /opt/openvpn-ui/openvpn-ui \
 && mkdir -p /opt/openvpn-ui/db

CMD ["/bin/bash", "/opt/start.sh"]
