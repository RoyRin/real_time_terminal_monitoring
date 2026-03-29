FROM python:3.11-slim

# Install demo-friendly utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash curl wget netcat-openbsd nmap dnsutils procps net-tools \
    vim-tiny less coreutils && \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pyyaml

# Copy RTT components
COPY hooks/rtt_hook.sh /opt/rtt/hooks/rtt_hook.sh
COPY bin/rtt_evaluate.py /opt/rtt/bin/rtt_evaluate.py
COPY bin/rtt_diff_eval.py /opt/rtt/bin/rtt_diff_eval.py
COPY rules/default_rules.yaml /opt/rtt/rules/default_rules.yaml

# Create base directories (volumes will mount over these)
RUN mkdir -p /root/.rtt/logs /root/.rtt/rules/llm_generated /root/.rtt/reports

# Entrypoint seeds default rules + logs if volume is empty
COPY web/entrypoint.sh /opt/rtt/entrypoint.sh
RUN chmod +x /opt/rtt/entrypoint.sh

# Configure bash to source the RTT hook
RUN echo 'export RTT_EVALUATE=/opt/rtt/bin/rtt_evaluate.py' >> /root/.bashrc && \
    echo 'source /opt/rtt/hooks/rtt_hook.sh' >> /root/.bashrc

ENTRYPOINT ["/opt/rtt/entrypoint.sh"]
