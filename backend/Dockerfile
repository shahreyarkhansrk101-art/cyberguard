FROM python:3.12-slim

WORKDIR /app

# System dependencies for scanning tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    curl \
    wget \
    git \
    libpq-dev \
    gcc \
    g++ \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Non-root user for security
RUN groupadd -r cyberguard && useradd -r -g cyberguard cyberguard
RUN mkdir -p /app/reports && chown -R cyberguard:cyberguard /app
USER cyberguard

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
