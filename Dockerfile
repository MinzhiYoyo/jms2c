# Build stage
FROM golang:1.26-alpine AS builder
ARG VERSION=v1.0.1
ARG REVISION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.appVersion=${VERSION}" \
    -o /out/jms2c .

# Runtime stage
FROM alpine:3.20
ARG VERSION=v1.0.1
ARG REVISION=dev
LABEL org.opencontainers.image.title="jms2c" \
      org.opencontainers.image.description="JustMySocks to Mihomo configuration distribution service" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/MinzhiYoyo/jms2c" \
      org.opencontainers.image.licenses="MIT"
RUN apk --no-cache add ca-certificates tzdata \
    && addgroup -S -g 10001 jms2c \
    && adduser -S -D -H -u 10001 -G jms2c jms2c
WORKDIR /app
COPY --from=builder /out/jms2c /app/jms2c
COPY LICENSE /app/LICENSE
COPY packaging /app/packaging
RUN mkdir -p /app/data && chown -R jms2c:jms2c /app
USER 10001:10001
VOLUME ["/app/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/app/jms2c"]
CMD ["serve"]
