FROM golang:1.27-alpine AS builder

ARG VERSION=dev

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=${VERSION}" -o gatekeeper ./cmd/gatekeeper

FROM alpine:latest AS runtime

RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata su-exec

WORKDIR /app
COPY --from=builder /build/gatekeeper .
COPY docker-entrypoint.sh /usr/local/bin/

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["docker-entrypoint.sh"]
