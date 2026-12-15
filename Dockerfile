# syntax=docker/dockerfile:1
# The public build of wetsign: docker build -t wetsign --build-arg VERSION=<version> .
# No Node stage: gate/assets/wetsign.js, the web component the library embeds, is committed.

# ---- build stage ----
# Matches the go line in go.mod. CGO is off, so the binary is static and runs on distroless.
FROM golang:1.27 AS build
WORKDIR /src
ENV CGO_ENABLED=0

# Dependencies first, so they stay cached while only the code changes
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
ARG VERSION=dev
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/wetsign ./cmd/wetsign

# ---- runtime stage ----
# Static distroless: no shell or package manager, CA certificates and tzdata included, runs as nonroot (65532).
FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/wetsign /usr/local/bin/wetsign
COPY LICENSE NOTICE /licenses/
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/wetsign"]
CMD ["proxy", "-config", "/etc/wetsign/config.yaml"]
