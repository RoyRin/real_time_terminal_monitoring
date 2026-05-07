FROM python:3.11-slim

# Install demo-friendly utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash curl wget netcat-openbsd nmap dnsutils procps net-tools \
    vim-tiny less coreutils && \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pyyaml

# Copy RTT components
COPY hooks/rtt_hook.sh /opt/rtt/hooks/rtt_hook.sh
COPY hooks/rtt_watchdog.sh /opt/rtt/hooks/rtt_watchdog.sh
COPY rtt/evaluate.py /opt/rtt/rtt/evaluate.py
COPY rtt/sigma.py /opt/rtt/rtt/sigma.py
COPY rtt/__init__.py /opt/rtt/rtt/__init__.py
COPY rules/default_rules.yaml /opt/rtt/rules/default_rules.yaml
COPY sigma_rules/ /opt/rtt/sigma_rules/

# Create base directories (volumes will mount over these)
RUN mkdir -p /root/.rtt/logs /root/.rtt/rules/llm_generated /root/.rtt/reports

# Entrypoint seeds default rules + logs if volume is empty
COPY web/entrypoint.sh /opt/rtt/entrypoint.sh
RUN chmod +x /opt/rtt/entrypoint.sh

# Configure bash to source the RTT hook
RUN echo 'export RTT_EVALUATE=/opt/rtt/rtt/evaluate.py' >> /root/.bashrc && \
    echo 'source /opt/rtt/hooks/rtt_hook.sh' >> /root/.bashrc

ENTRYPOINT ["/opt/rtt/entrypoint.sh"]
