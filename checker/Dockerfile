# PQ Agent Trust readiness checker.
# Build: docker build -t pqcheck .   Run: docker run --rm -p 8080:8080 pqcheck
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/pqcheck ./cmd/pqcheck

# distroless/static ships CA certificates (needed to verify target chains)
# and runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pqcheck /pqcheck
ENV PORT=8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/pqcheck"]
CMD ["serve"]
