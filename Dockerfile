FROM python:3.11-slim-trixie@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# prevent python from writing .pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# install dependencies first to leverage Docker layer caching
COPY requirements-docker.lock ./
RUN python -m pip install --no-cache-dir --only-binary=:all: --upgrade pip==26.2.0 setuptools==84.1.0

RUN python -m pip install --no-cache-dir --only-binary=:all: \
    --constraint requirements-docker.lock \
    "fastapi>=0.110.0" "opentelemetry-api<1.46" "uvicorn>=0.27.0" \
    "python-dotenv>=1.0.1" "requests>=2.31.0" "urllib3>=2.0" "pydantic>=2.0.0" \
    "openai>=1.12.0" "httpx>=0.27.0" "httpcore>=1.0,<2" \
    && python -m pip check \
    && python -m pip uninstall --yes pip \
    && python -c "import shutil, sysconfig; shutil.rmtree(sysconfig.get_path('stdlib') + '/ensurepip')"

# copy project source code
# Install verified Debian security updates
RUN apt-get -o APT::Update::Error-Mode=any update \
    && apt-get install -y --no-install-recommends \
       --only-upgrade --no-remove \
       libzstd1=1.5.7+dfsg-1+deb13u1 \
       login.defs=1:4.17.4-2+deb13u1 \
       passwd=1:4.17.4-2+deb13u1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY main.py ./
COPY contracts/*.py ./contracts/
COPY gate/*.py ./gate/
COPY reasoning/*.py ./reasoning/
COPY mediator/*.py ./mediator/
COPY execution/*.py ./execution/
COPY evidence_store/*.py ./evidence_store/
COPY reporting/*.py ./reporting/
COPY sentinelgate/*.py ./sentinelgate/
COPY sentinelgate/assets/*.html sentinelgate/assets/*.css sentinelgate/assets/*.js ./sentinelgate/assets/

# Keep application files root-owned; initialize runtime state separately.
RUN install -d -m 0700 -o 10001 -g 10001 /var/lib/sentinelgate/config /app/audit_logs

ENV HOME=/tmp
USER 10001:10001

EXPOSE 8000

# start the FastAPI orchestrator service
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
