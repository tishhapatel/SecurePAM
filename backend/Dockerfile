FROM python:3.12-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Copy and install the local policy-engine package first
COPY policy-engine /policy-engine
RUN pip install --no-cache-dir /policy-engine

# Install Python dependencies (without the broken editable path)
COPY backend/requirements.txt .
RUN grep -v '^\-e \.\.' requirements.txt | pip install --no-cache-dir -r /dev/stdin

# Copy application code
COPY backend/ .

# Create non-root user
RUN adduser --disabled-password --gecos "" appuser && \
    mkdir -p /data/recordings /data/recordings/rdp /data/recordings/web /data/logs && \
    chown -R appuser:appuser /app /data
USER appuser

# Expose port
EXPOSE 8000

# Start with migrations then uvicorn
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"]
