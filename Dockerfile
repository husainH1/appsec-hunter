# Multi-stage defensive build for AppSec Hunter
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/appsec-hunter ./cmd/appsec-hunter

FROM alpine:3.21
RUN apk add --no-cache bash grep ca-certificates && \
    adduser -D -u 10001 hunter
WORKDIR /app
COPY --from=builder /out/appsec-hunter /app/appsec-hunter
COPY config/ /app/config/
COPY scripts/ /app/scripts/
COPY examples/ /app/examples/
RUN chmod +x /app/scripts/*.sh && chown -R hunter:hunter /app
USER hunter
EXPOSE 8080
ENTRYPOINT ["/app/appsec-hunter"]
CMD ["help"]
