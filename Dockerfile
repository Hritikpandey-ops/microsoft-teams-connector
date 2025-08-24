FROM golang:1.23-alpine AS builder

RUN apk add --no-cache git ca-certificates tzdata

ENV USER=appuser
ENV UID=10001

RUN adduser \
    --disabled-password \
    --gecos "" \
    --home "/nonexistent" \
    --shell "/sbin/nologin" \
    --no-create-home \
    --uid "${UID}" \
    "${USER}"

WORKDIR /build

COPY go.mod go.sum ./

RUN go mod download && go mod verify

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags='-w -s -extldflags "-static"' \
    -a -installsuffix cgo \
    -o teams-security-monitor .

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group

COPY --from=builder /build/teams-security-monitor /teams-security-monitor

COPY --from=builder /build/templates ./templates/
COPY --from=builder /build/static ./static/
COPY --from=builder /build/mock-data ./mock-data/

USER appuser:appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/teams-security-monitor", "--health-check"] || exit 1

ENV PORT=8080
ENV ENVIRONMENT=production

ENTRYPOINT ["/teams-security-monitor"]
