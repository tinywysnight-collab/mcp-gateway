FROM docker.io/library/golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY sdk/go.mod sdk/go.sum ./sdk/
RUN go mod download && go mod verify
COPY sdk ./sdk
COPY internal ./internal
COPY cmd ./cmd
COPY demos ./demos
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/gateway ./demos/orders ./demos/support

FROM scratch
ARG PROGRAM=gateway
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/${PROGRAM} /service
USER 65532:65532
ENTRYPOINT ["/service"]
