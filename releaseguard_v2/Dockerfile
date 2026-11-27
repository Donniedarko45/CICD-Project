FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m -u 10001 app
COPY releaseguard releaseguard
COPY config config
RUN mkdir data && chown app:app data
USER app
EXPOSE 8000
CMD ["uvicorn","releaseguard.api:app","--host","0.0.0.0","--port","8000"]
