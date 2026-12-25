# swap-record and an SSH client, nothing else. Build from the root of the repository.
FROM docker.io/library/golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /swap-record ./cmd/swap-record

FROM docker.io/library/alpine:3.23
RUN apk add --no-cache openssh-client-default openssh-keygen ca-certificates && adduser -D -u 10001 -h /tmp recorder
COPY --from=build /swap-record /usr/bin/swap-record
USER 10001
ENTRYPOINT ["swap-record"]
CMD ["serve"]
