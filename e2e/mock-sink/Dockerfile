FROM golang:1.27.4-alpine AS builder
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /mock-sink .

FROM alpine:3.24
RUN adduser -D -u 10001 appuser
COPY --from=builder /mock-sink /usr/local/bin/mock-sink
USER 10001:10001
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/mock-sink"]
