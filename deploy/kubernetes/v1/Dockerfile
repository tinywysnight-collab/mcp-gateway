FROM docker.io/library/golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY internal ./internal
COPY pkg ./pkg
COPY cmd ./cmd
COPY demos ./demos
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/gateway ./demos/mcp-notes ./demos/mcp-projects ./demos/rest-profile ./demos/rest-reports

FROM scratch
ARG PROGRAM=gateway
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/${PROGRAM} /service
USER 65532:65532
ENTRYPOINT ["/service"]
