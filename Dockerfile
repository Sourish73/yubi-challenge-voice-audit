FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY policies/ ./policies/
COPY src/ ./src/
COPY tests/ ./tests/
COPY README.md SUBMISSION.md ./

RUN pytest -v

CMD ["python", "-m", "src.cli", "--calls", "100000", "--verify-determinism", "--benchmark-baseline"]
