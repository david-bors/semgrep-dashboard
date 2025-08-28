FROM golang:1.22-alpine AS builder

RUN apk add --no-cache gcc musl-dev

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY main.go .

RUN go mod tidy

# Build the Go app with CGO enabled
# CGO_ENABLED=1 is required for Tree-sitter dependencies.
# -o /go/bin/app builds the application to the /go/bin directory
RUN CGO_ENABLED=1 GOOS=linux go build -o /go/bin/app .

FROM alpine:latest

COPY --from=builder /go/bin/app /app

EXPOSE 8081

CMD ["/app"] 