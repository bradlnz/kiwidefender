FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /kiwidefender ./cmd/kiwidefender

FROM scratch
COPY --from=build /kiwidefender /kiwidefender
ENTRYPOINT ["/kiwidefender"]
