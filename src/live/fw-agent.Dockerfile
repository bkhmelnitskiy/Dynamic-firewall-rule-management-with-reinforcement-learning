# Kontener agenta zapory do pokazu na żywo (src/live/live_agent.py).
# Ubuntu 24.04, bo ma nft 1.0.9 (potrzebne `destroy element`); do tego libnftables, tcpdump i numpy.
# Kod projektu nie jest kopiowany do obrazu - docker-compose.live.yml montuje katalog projektu jako /project.
FROM ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-numpy nftables tcpdump iproute2 \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1
WORKDIR /project
