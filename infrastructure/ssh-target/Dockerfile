FROM alpine:3.20

RUN apk add --no-cache openssh-server bash sudo shadow curl \
    && useradd -m -s /bin/bash pamuser \
    && echo 'pamuser:SecurePAM_SSH_2026!' | chpasswd \
    && mkdir -p /var/run/sshd /shared_known_hosts /var/ossec/bin

# Provide a Wazuh-like diagnostic helper inside the lab target for realistic PAM command demos
RUN printf '#!/bin/sh\necho "Wazuh HIDS agent control (lab target): agent_001 active (ssh-target.internal)"\n' > /var/ossec/bin/agent_control \
    && chmod +x /var/ossec/bin/agent_control

RUN sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config

COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && chmod +x /entrypoint.sh

EXPOSE 22
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD nc -z 127.0.0.1 22 || exit 1
ENTRYPOINT ["/entrypoint.sh"]
