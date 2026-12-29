# syntax=docker/dockerfile:1.7

# hadolint ignore=DL3007
FROM casjaysdev/go:latest AS builder

ARG TARGETARCH
ARG VERSION=devel
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
ARG OFFICIAL_SITE

WORKDIR /app
# hadolint ignore=DL3018
RUN apk add --no-cache git bash
COPY go.mod go.sum ./
COPY third_party/go-smtp/ ./third_party/go-smtp/
RUN go mod download
COPY . .
RUN go run ./src/cmd/api-spec --output-dir /tmp/generated-api \
    && cmp src/swagger/openapi.json /tmp/generated-api/openapi.json \
    && cmp src/graphql/schema.graphql /tmp/generated-api/schema.graphql
RUN --mount=type=tmpfs,target=/tmp,size=8589934592 \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -p=2 -buildvcs=false -trimpath \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" \
    -o /app/binary/postelyra ./src

# hadolint ignore=DL3007
FROM alpine:latest

ARG VERSION=devel
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID

# hadolint ignore=DL3018
RUN apk add --no-cache git curl bash tini tor i2pd tzdata ca-certificates
COPY --from=builder /app/binary/postelyra /usr/local/bin/postelyra
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile
RUN chmod 755 /usr/local/bin/postelyra /usr/local/bin/entrypoint.sh

ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

EXPOSE 80
STOPSIGNAL SIGRTMIN+3
# hadolint ignore=DL3025
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD /usr/local/bin/postelyra --status || exit 1
ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
