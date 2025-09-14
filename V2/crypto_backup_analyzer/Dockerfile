# Dockerfile for Crypto Backup Analyzer
FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt
CMD ["python", "cli/main.py"]
