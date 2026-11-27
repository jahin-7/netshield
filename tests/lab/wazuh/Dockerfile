# Test-only image: a real Wazuh manager or agent from Wazuh's own apt repository.
#   podman build --build-arg PKG=wazuh-manager -t nsl-wazuh-manager .
#   podman build --build-arg PKG=wazuh-agent   -t nsl-wazuh-agent .
# Used only by tests/lab/test_endpoint.sh. Never run on a household device.
FROM docker.io/library/ubuntu:24.04
ARG PKG=wazuh-manager
ARG WAZUH_VERSION=4.14.11-1
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      curl gnupg ca-certificates procps openssl iproute2 python3 && \
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH -o /tmp/wazuh.key && \
    gpg --show-keys --with-fingerprint /tmp/wazuh.key && \
    gpg --dearmor </tmp/wazuh.key >/usr/share/keyrings/wazuh.gpg && chmod 644 /usr/share/keyrings/wazuh.gpg && rm /tmp/wazuh.key && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" >/etc/apt/sources.list.d/wazuh.list && \
    apt-get update && apt-cache policy ${PKG} | head -4 && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y ${PKG}=${WAZUH_VERSION} && \
    rm -rf /var/lib/apt/lists/*
