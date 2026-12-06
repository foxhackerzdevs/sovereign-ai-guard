FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /sovereign-webhook ./cmd/sovereign-webhook

FROM scratch
COPY --from=builder /sovereign-webhook /sovereign-webhook
USER 65532:65532
ENTRYPOINT ["/sovereign-webhook"]
