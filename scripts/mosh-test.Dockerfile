# What crates/termoak-ssh/tests/mosh.rs needs: a real sshd and mosh-server.
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables less locales mosh openssh-server procps \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd
