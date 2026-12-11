FROM python:3.12-alpine AS builder
COPY . /app
WORKDIR /app
RUN pip install --no-cache-dir build && python3 -m build --wheel

FROM python:3.12-alpine
COPY --from=builder /app/dist/*.whl /app/
WORKDIR /app
RUN pip install --no-cache-dir /app/*.whl
