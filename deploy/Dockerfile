FROM python:3.12-slim

WORKDIR /app
COPY app.py LICENSE README.md ./
COPY northstar ./northstar
COPY static ./static
COPY deploy ./deploy

ENV HOST=0.0.0.0 \
    PORT=8080 \
    NORTHSTAR_DATA_DIR=/app/data \
    NORTHSTAR_CONNECTOR_MODE=fixture \
    SPRITES_GENERATION=v2

VOLUME ["/app/data"]
EXPOSE 8080

CMD ["python3", "app.py"]
