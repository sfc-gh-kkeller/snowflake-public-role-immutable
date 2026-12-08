FROM ghcr.io/prefix-dev/pixi:latest

WORKDIR /srv
COPY pixi.toml pixi.lock ./
RUN pixi install -e prod --locked
COPY app/ ./app/

EXPOSE 8080
CMD ["pixi", "run", "-e", "prod", "--frozen", "uvicorn", "--app-dir", "app", "main:app", "--host", "0.0.0.0", "--port", "8080"]
