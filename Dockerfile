FROM python:3.11-slim@sha256:61e01f72680f86a5279ad510818ab7b2ee9f049822589d4e34e33e044360356c

# prevent python from writing .pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# install dependencies first to leverage Docker layer caching
COPY requirements.txt requirements-docker.lock ./
RUN python -m pip install --no-cache-dir -r requirements-docker.lock -r requirements.txt \
    && python -m pip check

# copy project source code
COPY . .

EXPOSE 8000

# start the FastAPI orchestrator service
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]