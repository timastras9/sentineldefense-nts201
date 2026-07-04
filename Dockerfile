FROM python:3.12-slim

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Non-root runtime user (least privilege — NIST 800-171 3.1.5 / 3.4.6).
RUN useradd --create-home sentinel && chown -R sentinel:sentinel /app
USER sentinel

EXPOSE 8000
