FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ .

EXPOSE 8005

CMD ["sh", "-c", "python -m alembic upgrade head && WEB_CONCURRENCY=1 exec uvicorn app.main:app --host 0.0.0.0 --port 8005 --workers 1"]
