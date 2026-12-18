# Secupipe-API als Container: statisches Go-Binary auf Distroless (ohne Shell und Paketmanager),
# läuft als Nutzer nonroot. Migrationen und Zeitzonen sind ins Binary eingebettet.
#
#   docker build -t secupipe-api .
#   docker run -p 8090:8090 -e DATABASE_URL=postgres://… secupipe-api

FROM --platform=$BUILDPLATFORM golang:1.27.3 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM gcr.io/distroless/static-debian13:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="secupipe-api" \
      org.opencontainers.image.source="https://github.com/costa-chown/secupipe-api" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/api /usr/local/bin/secupipe-api
# im Container auf allen Schnittstellen lauschen (Standard ohne Container: nur 127.0.0.1)
ENV ADDR=:8090
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=6 CMD ["/usr/local/bin/secupipe-api", "healthcheck"]
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/secupipe-api"]
