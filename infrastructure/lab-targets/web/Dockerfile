FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.115.6 uvicorn[standard]==0.32.1 python-multipart==0.0.20

COPY app.py /app/app.py

RUN useradd -r -u 10001 -s /usr/sbin/nologin appuser
USER 10001:10001

EXPOSE 8088
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8088"]
