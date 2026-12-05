FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app
COPY examples /app/examples

# The same image runs either role; docker-compose overrides the command.
EXPOSE 8080

CMD ["uvicorn", "app.proxy.main:app", "--host", "0.0.0.0", "--port", "8080"]
