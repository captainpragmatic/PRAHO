ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION}
ARG UBUNTU_VERSION
ENV container=docker
# Ubuntu 26.04 hosts run sudo-rs by default. The 26.04 image adds the pinned sudo-rs beside classic sudo, so
# the CrowdSec gateway's sudoers grant is qualified under each (update-alternatives selects one per test).
# A new sudo-rs in the archive fails this pin on purpose: it needs requalifying.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd systemd-sysv openssh-server python3 python3-apt python3-venv sudo ufw iproute2 nftables git ca-certificates \
    && if [ "$UBUNTU_VERSION" = "26.04" ]; then \
         DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
           sudo-rs=0.2.13-0ubuntu1.3; \
       fi \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && ssh-keygen -A \
    && systemctl enable ssh.socket \
    && python3 -m venv /opt/controller \
    && /opt/controller/bin/pip install --no-cache-dir ansible-core==2.20.6
# Galaxy first, else GitHub at the pinned release commits (requirements-github.yml), then check the versions and
# that every file FILES.json lists is present.
# A test keeps the pins equal. The docker tests allow a build 300 s: Galaxy gets at most 35 s (30 plus the kill grace)
# and GitHub 160 s, leaving 105 s for apt, pip and this check, which took about 30 s uncached (2026-12-28).
RUN { timeout -k 5 30 /opt/controller/bin/ansible-galaxy collection install --force -p /root/.ansible/collections \
        --timeout 20 ansible.posix:2.2.0 community.general:12.6.1 \
      || { echo "⚠️ [Ansible] Galaxy unavailable, installing pinned commits from GitHub" \
           && timeout -k 10 150 /opt/controller/bin/ansible-galaxy collection install --force --no-deps \
              -p /root/.ansible/collections \
              git+https://github.com/ansible-collections/ansible.posix.git,d9af430396cd12fce473d29182305b1617125da7 \
              git+https://github.com/ansible-collections/community.general.git,1a7f01d0b2b10e9b31bb241b6dd01e7509cb101e; }; } \
    && /opt/controller/bin/python -c 'import json, os, sys; d = lambda p: "/root/.ansible/collections/ansible_collections/" + p.split("=")[0].replace(".", "/"); bad = [p for p in sys.argv[1:] if json.load(open(d(p) + "/MANIFEST.json"))["collection_info"]["version"] != p.split("=")[1] or not all(os.path.exists(os.path.join(d(p), f["name"])) for f in json.load(open(d(p) + "/FILES.json"))["files"])]; sys.exit("wrong or incomplete collections: %s" % bad if bad else 0)' \
       ansible.posix=2.2.0 community.general=12.6.1
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
