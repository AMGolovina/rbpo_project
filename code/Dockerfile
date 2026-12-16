#делал участник M1
FROM python:3.12.15-slim@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt && python -m pip check
COPY server.py database.py security.py ./
RUN mkdir /data
ENV DATABASE=/data/orders.sqlite3
EXPOSE 8000
HEALTHCHECK --interval=3s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/health', timeout=2).close()"]
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
