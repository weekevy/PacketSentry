FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=5 \
    DEBIAN_FRONTEND=noninteractive \
    NETARESENAL_HOME=/app

# Headless capture engine. iw/aircrack-ng and the wireless driver tools stay on
# the host: monitor mode needs the host kernel and the physical adapter.
# Preseed wireshark-common so the image build never blocks on a debconf prompt.
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" \
        | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        tshark \
        tcpdump \
        libpcap-dev \
        iproute2 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --upgrade pip \
    && python -m pip install .

COPY config ./config
COPY scripts ./scripts
RUN chmod +x scripts/entrypoint.sh scripts/install_host_tools.sh \
    && mkdir -p /app/data

ENTRYPOINT ["/app/scripts/entrypoint.sh"]
CMD ["run"]
