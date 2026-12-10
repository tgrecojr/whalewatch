# @spec DEPLOY-IMG-001, DEPLOY-IMG-002, DEPLOY-IMG-003, DEPLOY-IMG-004, DEPLOY-IMG-005, DEPLOY-IMG-006
# One target for each program: api, worker, dbsync, dbupdater, migrate.
#
# Build with scripts/build-images.sh, which gives the worker's tool digests as build
# arguments. A tool digest depends on the platform, so a build is for one platform.
# See docs/intent/deployment/deployment-design.md § Images.

FROM golang:1.27@sha256:a9a48511c94092783cd3f8021dc1588e1a8c38c7a1a1365dc14014785c9da7bc AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/ ./cmd/api ./cmd/worker ./cmd/dbsync ./cmd/dbupdater ./cmd/migrate

# The tools are installed by the script that pins them, which checks each download
# against its published checksum.
FROM golang:1.27@sha256:a9a48511c94092783cd3f8021dc1588e1a8c38c7a1a1365dc14014785c9da7bc AS installed-tools
COPY scripts/install-tools.sh /install-tools.sh
RUN /install-tools.sh /out

# The digests of the installed binaries, which the build script reads.
FROM installed-tools AS digests
RUN mkdir /digests && for t in syft grype trivy; do sha256sum "/out/$t" | cut -d' ' -f1 > "/digests/$t"; done

FROM scratch AS tool-digests
COPY --from=digests /digests/ /

# A binary that is not the one named by its digest fails the build.
FROM installed-tools AS tools
ARG SYFT_SHA256
ARG GRYPE_SHA256
ARG TRIVY_SHA256
RUN test -n "$SYFT_SHA256" && test -n "$GRYPE_SHA256" && test -n "$TRIVY_SHA256" \
    && echo "$SYFT_SHA256  /out/syft" | sha256sum -c - \
    && echo "$GRYPE_SHA256  /out/grype" | sha256sum -c - \
    && echo "$TRIVY_SHA256  /out/trivy" | sha256sum -c -

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS api
COPY --from=build /out/api /api
USER 10002
EXPOSE 8080
ENTRYPOINT ["/api"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/api", "--check"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS worker
ARG SYFT_SHA256
ARG GRYPE_SHA256
ARG TRIVY_SHA256
COPY --from=build /out/worker /worker
COPY --from=tools /out/syft /usr/local/bin/syft
COPY --from=tools /out/grype /usr/local/bin/grype
COPY --from=tools /out/trivy /usr/local/bin/trivy
ENV WHALEWATCH_SYFT_SHA256=${SYFT_SHA256} \
    WHALEWATCH_GRYPE_SHA256=${GRYPE_SHA256} \
    WHALEWATCH_TRIVY_SHA256=${TRIVY_SHA256}
USER 10002
EXPOSE 8081
ENTRYPOINT ["/worker"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["/worker", "--check"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS dbsync
COPY --from=build /out/dbsync /dbsync
USER 10001
ENTRYPOINT ["/dbsync"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/dbsync", "--check"]

# The updater runs once and exits, so it has no health check. It runs Grype and
# Trivy, the same builds as the worker's, and not Syft.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS dbupdater
COPY --from=build /out/dbupdater /dbupdater
COPY --from=tools /out/grype /usr/local/bin/grype
COPY --from=tools /out/trivy /usr/local/bin/trivy
# The updater compares its tools with these digests before it runs either.
ARG GRYPE_SHA256
ARG TRIVY_SHA256
ENV WHALEWATCH_GRYPE_SHA256=${GRYPE_SHA256} \
    WHALEWATCH_TRIVY_SHA256=${TRIVY_SHA256}
USER 10001
ENTRYPOINT ["/dbupdater"]

# The migration runs once and exits, so it has no health check.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS migrate
COPY --from=build /out/migrate /migrate
USER 10002
ENTRYPOINT ["/migrate"]
