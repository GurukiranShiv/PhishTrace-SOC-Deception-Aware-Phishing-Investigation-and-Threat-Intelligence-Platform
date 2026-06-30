# Playwright base image includes browser dependencies for sandbox screenshots.
FROM mcr.microsoft.com/playwright/python:v1.49.1-noble

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV STORAGE_DIR=/app/storage
ENV REPORTS_DIR=/app/storage/reports
EXPOSE 8000
CMD ["uvicorn", "phishintent.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
