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
COPY rules/default_rules.yaml /opt/rtt/rules/default_rules.yaml

# Setup RTT runtime directories and rules
RUN mkdir -p /root/.rtt/logs /root/.rtt/rules/llm_generated /root/.rtt/reports && \
    cp /opt/rtt/rules/default_rules.yaml /root/.rtt/rules/default_rules.yaml && \
    touch /root/.rtt/logs/commands.jsonl /root/.rtt/logs/alerts.jsonl

# Configure bash to source the RTT hook, with explicit evaluate path
RUN echo 'export RTT_EVALUATE=/opt/rtt/bin/rtt_evaluate.py' >> /root/.bashrc && \
    echo 'source /opt/rtt/hooks/rtt_hook.sh' >> /root/.bashrc

# Container stays alive; host connects via docker exec
CMD ["tail", "-f", "/dev/null"]
