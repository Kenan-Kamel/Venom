FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

# Core build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gcc g++ clang clang-tools lld \
    cmake make bear \
    python3 python3-pip python3-venv \
    git curl wget ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Tier 1: Fast sweep
RUN apt-get update && apt-get install -y --no-install-recommends \
    cppcheck clang-tidy sparse \
    && rm -rf /var/lib/apt/lists/*

# Tier 2: Path-sensitive (semgrep via pip)
RUN pip3 install --break-system-packages semgrep flawfinder

# Tier 3 & 4: Heavier tools (optional, installed if available)
RUN apt-get update && apt-get install -y --no-install-recommends \
    coccinelle \
    && rm -rf /var/lib/apt/lists/* || true

# Venom itself
WORKDIR /opt/venom
COPY pyproject.toml .
COPY venom/ venom/
COPY scripts/ scripts/
COPY viewer/ viewer/
COPY Makefile .

RUN pip3 install --break-system-packages -e .

# Default: run venom
ENTRYPOINT ["venom"]
CMD ["--help"]
