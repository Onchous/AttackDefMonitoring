# Build backend
FROM golang:1.26 AS backend_builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/*
COPY ./go.mod ./go.sum ./
RUN go mod download

COPY ./ ./
# The checked-in frontend bundle lets deployment work when npm is unreachable.
# Rebuild web/dist with `cd web && npm run build` after changing the UI.
RUN test -s ./web/dist/index.html && go build -o ./bin/pkappa2 ./cmd/pkappa2/main.go

# Run
FROM ubuntu:latest
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 python3 python3-dev python3-pip && rm -rf /var/lib/apt/lists/*
COPY converters/pkappa2lib/requirements.txt requirements.txt
RUN python3 -m pip install --break-system-packages --upgrade -r requirements.txt

COPY --from=backend_builder /app/bin/pkappa2 ./pkappa2
COPY --from=backend_builder /app/web/dist ./web/dist

# The original image's adduser allocated UID/GID 1001 after Ubuntu's
# built-in 1000 account. Keep that identity for existing /data volumes.
RUN groupadd --gid 1001 pkappa2 && useradd --uid 1001 --gid pkappa2 --create-home pkappa2
RUN mkdir -p /data /pcaps_in /app/converters /farm-exports && \
    chown pkappa2:pkappa2 /data /pcaps_in /app/converters /farm-exports
USER pkappa2

EXPOSE 6752
VOLUME /data
VOLUME /pcaps_in
VOLUME /app/converters
VOLUME /farm-exports

ENV PKAPPA2_BASE_DIR="/data"
ENV PKAPPA2_WATCH_DIR="/pcaps_in"
ENV PKAPPA2_ADDRESS=":6752"

ENTRYPOINT [ "/app/pkappa2" ]
