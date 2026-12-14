FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends arp-scan iproute2 tzdata && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py index.html ./
ENV DATA_DIR=/data
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8090}"]
