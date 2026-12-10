FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        nginx \
        openssh-server \
        python3 \
        sudo \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /run/systemd/system \
    && useradd --create-home --shell /bin/bash remediator \
    && usermod -p '*' remediator \
    && mkdir -p /home/remediator/.ssh \
    && chown remediator:remediator /home/remediator/.ssh \
    && chmod 0700 /home/remediator/.ssh

RUN printf '%s\n' \
    'PermitRootLogin no' \
    'PasswordAuthentication no' \
    'KbdInteractiveAuthentication no' \
    'PubkeyAuthentication yes' \
    'UsePAM no' \
    'AllowUsers remediator' \
    > /etc/ssh/sshd_config.d/hardened.conf

RUN printf '%s\n' \
    'remediator ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx' \
    'remediator ALL=(root) NOPASSWD: /usr/bin/systemctl status nginx' \
    > /etc/sudoers.d/remediator \
    && chmod 0440 /etc/sudoers.d/remediator \
    && visudo -cf /etc/sudoers.d/remediator

COPY systemctl /usr/bin/systemctl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/bin/systemctl /usr/local/bin/entrypoint.sh \
    && chmod 0755 /usr/bin/systemctl /usr/local/bin/entrypoint.sh

EXPOSE 22 80

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1/', timeout=2)" || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
