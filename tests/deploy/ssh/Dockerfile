ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION}
ARG UBUNTU_VERSION
ENV container=docker
# Ubuntu 26.04 hosts run sudo-rs by default. The 26.04 image adds the pinned sudo-rs beside classic sudo, so
# the CrowdSec gateway's sudoers grant is qualified under each (update-alternatives selects one per test).
# A new sudo-rs in the archive fails this pin on purpose: it needs requalifying.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd systemd-sysv openssh-server python3 python3-apt python3-venv sudo ufw iproute2 nftables \
    && if [ "$UBUNTU_VERSION" = "26.04" ]; then \
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
           sudo-rs=0.2.13-0ubuntu1.3; \
       fi \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && ssh-keygen -A \
    && systemctl enable ssh.socket \
    && python3 -m venv /opt/controller \
    && /opt/controller/bin/pip install --no-cache-dir ansible-core==2.20.6 \
    && /opt/controller/bin/ansible-galaxy collection install ansible.posix:2.2.0 community.general:12.6.1
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
