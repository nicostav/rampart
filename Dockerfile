# syntax=docker/dockerfile:1
# Multi-stage build: compile the Go binary, run it in a scratch image as a
# non-root user. The SQLite driver (modernc.org/sqlite) is pure Go, so
# CGO_ENABLED=0 works and no runtime libs are needed.

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# tests run at image build time; golden fixtures prove the parsers match Python
# tests use testdata/ (fixtures + golden) at BUILD time only; the runtime image
# gets no sample data and no samples/ — real configs are uploaded by users
RUN go test ./... \
 && CGO_ENABLED=0 go build -o /out/fwreview ./cmd/fwreview \
 && mkdir -p /data && chown 65534:65534 /data

FROM scratch
COPY --from=build /out/fwreview /fwreview
COPY --from=build /src/web /app/web
# /data keeps its 65534 ownership when a named volume is first mounted there
# (COPY resets ownership, hence --chown)
COPY --from=build --chown=65534:65534 /data /data
USER 65534:65534
WORKDIR /app
VOLUME ["/data"]
EXPOSE 8000
ENTRYPOINT ["/fwreview"]
CMD ["serve", "-addr", "0.0.0.0:8000", "-data", "/data", "-web", "/app/web"]
