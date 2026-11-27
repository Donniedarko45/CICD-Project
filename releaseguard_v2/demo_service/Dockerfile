FROM python:3.13-slim
WORKDIR /app
COPY __main__.py /app/app.py
USER 65532:65532
EXPOSE 8080
CMD ["python", "-B", "/app/app.py", "--host", "0.0.0.0"]
