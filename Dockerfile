FROM golang:1.24-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/honeypot .


FROM alpine:3.20

RUN adduser -D -H -s /sbin/nologin app && apk add --no-cache ca-certificates
WORKDIR /app

COPY --from=build /out/honeypot /app/honeypot

USER app
EXPOSE 27017
ENTRYPOINT ["/app/honeypot"]
