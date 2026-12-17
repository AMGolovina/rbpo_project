#делал участник M1
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir pip==26.3.1 && \
    python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt && python -m pip check
COPY server.py database.py security.py ./
RUN mkdir /data && chown 10001:10001 /data
ENV DATABASE=/data/orders.sqlite3
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=3s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health', timeout=2).close()"]
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
