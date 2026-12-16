# Build from the repository root:  docker build -f docker/sinkhole/Dockerfile -t scamspammer/sinkhole .
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=localhost" \
      -keyout /etc/sinkhole.key -out /etc/sinkhole.crt
COPY src/scamspammer/sandbox/sinkhole.py /opt/sinkhole.py
ENTRYPOINT ["python", "-u", "/opt/sinkhole.py", "--cert", "/etc/sinkhole.crt", "--key", "/etc/sinkhole.key"]
