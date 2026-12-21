# acme agent in Home Assistant (docs/agent-homeassistant.md): acme-agent's own package of this
# release, its SHA-256 checked - the same program as on every other server
ARG BUILD_FROM
FROM ${BUILD_FROM}
ARG AGENT_VERSION
ARG AGENT_SHA256
ENV ACME_AGENT_HA=1 \
    ACME_AGENT_ETC=/data/etc \
    ACME_AGENT_STATE=/data/net \
    ACME_AGENT_ROOT_STATE=/data/root \
    ACME_AGENT_RUN=/run/acme-agent \
    ACME_AGENT_NO_SYSTEMD=1 \
    PYTHONDONTWRITEBYTECODE=1
RUN apk add --no-cache python3 openssl curl \
    && curl -fsSL -o /tmp/agent.tgz \
       "https://raw.githubusercontent.com/falco81/ACME/main/release/acme-agent-${AGENT_VERSION}.tar.gz" \
    && echo "${AGENT_SHA256}  /tmp/agent.tgz" | sha256sum -c - \
    && mkdir -p /opt/acme-agent \
    && tar -xzf /tmp/agent.tgz -C /opt/acme-agent --strip-components=1 \
    && rm -f /tmp/agent.tgz \
    && addgroup -S acme-agent \
    && adduser -S -D -H -G acme-agent -h /data/net -s /sbin/nologin acme-agent \
    && printf '#!/bin/sh\nexec python3 -I /data/lib/acme_agent.py "$@"\n' > /usr/local/bin/acme-agent \
    && chmod 0755 /usr/local/bin/acme-agent
ENTRYPOINT []
CMD ["python3", "-I", "/opt/acme-agent/acme_agent.py", "ha", "run"]
