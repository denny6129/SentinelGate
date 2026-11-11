FROM python:3.11-slim

# prevent python from writing .pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# install dependencies first to leverage Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# copy project source code
COPY . .

EXPOSE 8000

# start the FastAPI orchestrator service
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]