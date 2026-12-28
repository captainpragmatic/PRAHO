FROM ubuntu:26.04 AS runtime
ENV container=docker
# The nightly image builds against live Ubuntu mirrors: retry a failed index or package download,
# and give up on a stalled connection instead of waiting out the whole build timeout (#895).
RUN printf 'Acquire::Retries "5";\nAcquire::http::Timeout "30";\nAcquire::https::Timeout "30";\n' \
    > /etc/apt/apt.conf.d/80-praho-network
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd systemd-sysv openssh-server openssh-client python3 python3-apt sudo ufw iproute2 \
    curl ca-certificates gnupg git build-essential locales gettext dnsmasq-base unzip util-linux-extra \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && ssh-keygen -A && systemctl enable ssh.socket
RUN curl --fail --silent --show-error --location --retry 5 --retry-connrefused https://astral.sh/uv/install.sh -o /tmp/uv-install \
    && UV_INSTALL_DIR=/usr/local/bin sh /tmp/uv-install && rm /tmp/uv-install
ENV UV_PYTHON_INSTALL_DIR=/opt/praho-python UV_PYTHON_BIN_DIR=/opt/praho-python/bin
RUN uv python install 3.13
COPY pyproject.toml uv.lock /fixture-dependencies/
COPY services/platform/pyproject.toml /fixture-dependencies/services/platform/pyproject.toml
COPY services/portal/pyproject.toml /fixture-dependencies/services/portal/pyproject.toml
ENV UV_CACHE_DIR=/var/cache/praho-uv
WORKDIR /
RUN truncate -s 0 /etc/machine-id && rm -f /var/lib/dbus/machine-id
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

FROM runtime AS controller
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rsync \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN uv venv --python 3.13 /opt/controller \
    && uv pip install --python /opt/controller/bin/python ansible-core==2.20.6
# Galaxy first, else GitHub at the pinned release commits (requirements-github.yml; community.postgresql is pinned
# here only, and a test keeps every pin equal), then check the versions and that every file FILES.json lists is there.
RUN { timeout -k 10 300 /opt/controller/bin/ansible-galaxy collection install --force -p /root/.ansible/collections \
        --timeout 30 ansible.posix:2.2.0 community.general:12.6.1 community.postgresql:4.2.0 \
      || { echo "⚠️ [Ansible] Galaxy unavailable, installing pinned commits from GitHub" \
           && timeout -k 10 600 /opt/controller/bin/ansible-galaxy collection install --force --no-deps \
              -p /root/.ansible/collections \
              git+https://github.com/ansible-collections/ansible.posix.git,d9af430396cd12fce473d29182305b1617125da7 \
              git+https://github.com/ansible-collections/community.general.git,1a7f01d0b2b10e9b31bb241b6dd01e7509cb101e \
              git+https://github.com/ansible-collections/community.postgresql.git,015b88136d4ec5490ce91515b5def8b1f272afa3; }; } \
    && /opt/controller/bin/python -c 'import json, os, sys; d = lambda p: "/root/.ansible/collections/ansible_collections/" + p.split("=")[0].replace(".", "/"); bad = [p for p in sys.argv[1:] if json.load(open(d(p) + "/MANIFEST.json"))["collection_info"]["version"] != p.split("=")[1] or not all(os.path.exists(os.path.join(d(p), f["name"])) for f in json.load(open(d(p) + "/FILES.json"))["files"])]; sys.exit("wrong or incomplete collections: %s" % bad if bad else 0)' \
       ansible.posix=2.2.0 community.general=12.6.1 community.postgresql=4.2.0

FROM runtime AS platform
WORKDIR /fixture-dependencies
RUN uv sync --frozen --group platform --group portal --group prod --no-dev --no-install-workspace --no-install-project \
    && rm -rf .venv && chmod -R a+rX /var/cache/praho-uv /opt/praho-python
WORKDIR /

FROM runtime AS portal
WORKDIR /fixture-dependencies
RUN uv sync --frozen --group portal --group prod --no-dev --no-install-workspace --no-install-project \
    && rm -rf .venv && chmod -R a+rX /var/cache/praho-uv /opt/praho-python
WORKDIR /
