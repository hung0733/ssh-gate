FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sshgate-broker ./cmd/broker \
    && mkdir -p /out/downloads \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/downloads/sshgate-mcp-linux-amd64 ./cmd/sshgate-mcp \
    && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/downloads/sshgate-mcp-linux-arm64 ./cmd/sshgate-mcp \
    && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/downloads/sshgate-mcp-darwin-amd64 ./cmd/sshgate-mcp \
    && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/downloads/sshgate-mcp-darwin-arm64 ./cmd/sshgate-mcp

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/sshgate-broker /sshgate-broker
COPY --from=builder /out/downloads /downloads
EXPOSE 8080 8081
ENTRYPOINT ["/sshgate-broker"]
