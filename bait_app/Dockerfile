FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi uvicorn[standard] sqlalchemy psycopg[binary] python-multipart
COPY app /app/app
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]