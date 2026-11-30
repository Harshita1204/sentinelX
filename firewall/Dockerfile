FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY firewall/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY firewall/*.py ./
COPY agents/explainer.py ./explainer.py

ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
CMD ["python", "sentinel.py"]
