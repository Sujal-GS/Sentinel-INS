FROM python:3.12-slim

WORKDIR /app

# Install system dependencies (iptables for NET_ADMIN container)
RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    iproute2 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency files & source code
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PYTHONUNBUFFERED=1

CMD ["python", "scripts/run_staged_demo.py"]
