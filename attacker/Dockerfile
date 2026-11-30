# Attacker box for the demo: only ever targets the lab network (sentinel-net).
# Also runs the end-to-end test (./setup.sh test), so the host needs nothing but Docker.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap hping3 curl iputils-ping apache2-utils python3 \
 && rm -rf /var/lib/apt/lists/*
COPY tests/demo_test.py /tests/demo_test.py
ENV SX_IN_LAB=1
