# Build from the repository root:  docker build -f docker/linux-detonator/Dockerfile -t scamspammer/linux-detonator .
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
      strace ca-certificates curl wget python3 bash procps \
 && rm -rf /var/lib/apt/lists/* \
 && (userdel -r ubuntu || true) && useradd -m -u 1000 -s /bin/bash victim \
 && mkdir -p /sample /out && chown victim:victim /sample /out
COPY docker/linux-detonator/detonate.sh /usr/local/bin/detonate.sh
USER victim
WORKDIR /home/victim
ENTRYPOINT ["/bin/sh", "/usr/local/bin/detonate.sh"]
