FROM python:3.11-slim

# Install demo-friendly utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash curl wget netcat-openbsd nmap dnsutils procps net-tools \
    vim-tiny less coreutils && \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir pyyaml

# Copy RTT components.
#
# Post-monorepo-restructure (PR #6) the evaluator + sigma loader live under
# packages/rtt-core/rtt/ and the contracts under packages/rtt-contracts/.
# Copying from the legacy repo-root rtt/ directory would silently bake the
# pre-PR#4 sigma timestamp bug ("+00:00Z" double-suffix) into the image
# because that copy of sigma.py no longer exists at the legacy path.
COPY hooks/rtt_hook.sh /opt/rtt/hooks/rtt_hook.sh
COPY hooks/rtt_watchdog.sh /opt/rtt/hooks/rtt_watchdog.sh
COPY packages/rtt-core/rtt/evaluate.py /opt/rtt/rtt/evaluate.py
COPY packages/rtt-core/rtt/sigma.py /opt/rtt/rtt/sigma.py
COPY packages/rtt-core/rtt/core/ /opt/rtt/rtt/core/
COPY packages/rtt-contracts/rtt/contracts/ /opt/rtt/rtt/contracts/
# Source layout uses PEP 420 namespace packages; the flattened image copy is
# a single regular package, so seed an empty __init__.py.
RUN touch /opt/rtt/rtt/__init__.py
RUN pip install --no-cache-dir pydantic
COPY rules/default_rules.yaml /opt/rtt/rules/default_rules.yaml
COPY sigma_rules/ /opt/rtt/sigma_rules/

# Make the bundled rtt package importable inside the container.
ENV PYTHONPATH=/opt/rtt

# Create base directories (volumes will mount over these)
RUN mkdir -p /root/.rtt/logs /root/.rtt/rules/llm_generated /root/.rtt/reports

# Entrypoint seeds default rules + logs if volume is empty
COPY services/rtt-dashboard/entrypoint.sh /opt/rtt/entrypoint.sh
RUN chmod +x /opt/rtt/entrypoint.sh

# Configure bash to source the RTT hook
RUN echo 'export RTT_EVALUATE=/opt/rtt/rtt/evaluate.py' >> /root/.bashrc && \
    echo 'source /opt/rtt/hooks/rtt_hook.sh' >> /root/.bashrc

ENTRYPOINT ["/opt/rtt/entrypoint.sh"]
