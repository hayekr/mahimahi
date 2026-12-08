# Mahimahi

A web performance measurement toolkit

## Install

### Requirements

On Ubuntu (at least), you need the following packages to install mahimahi:
 * make
 * autoconf
 * libtool
 * iproute2
 * iptables
 * dnsmasq
 * apache2
 * apache2-dev
 * protobuf-compiler
 * pkg-config
 * libssl-dev
 * libxcb-present-dev
 * libpangomm-2.48-dev

### Install

Once all dependencies are met, you can install mahimahi by running:
 * `./autogen.sh`
 * `./configure`
 * `make`
 * `sudo make install`


### Docker

To build mahimahi as the Docker image `mahimahi-qldl`, run:
 * `docker/build.sh`

With the GitHub CLI (`gh`) installed and logged in, you can publish the image as a GitHub release by running:
 * `docker/release.sh`
