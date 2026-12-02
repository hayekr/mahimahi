FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

# Install dependencies
RUN \
    apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
        build-essential \
        make \
        autoconf \
        libtool \
        iproute2 \
        iptables \
        dnsmasq \
        apache2 \
        apache2-dev \
        protobuf-compiler \
        libprotobuf-dev \
        pkg-config \
        libssl-dev \
        ssl-cert \
        libxcb-present-dev \
        libpangomm-2.48-dev \
        gnuplot && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /mahimahi

# Copy files over
COPY . .

RUN \
    ./autogen.sh && \
    ./configure && \
    make -j$(nproc) && \
    make install
