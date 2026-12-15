FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" -o /hopd ./cmd/hopd

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10010 hop && mkdir /data && chown hop /data
COPY --from=build /hopd /usr/local/bin/hopd
COPY LICENSE internal/server/panel/GEIST-OFL.txt /usr/share/doc/hop/
USER hop
ENV HOPD_DATA=/data
VOLUME /data
EXPOSE 8000
ENTRYPOINT ["hopd"]
CMD ["serve"]
LABEL org.opencontainers.image.source=https://github.com/aronnaxlin/hop \
      org.opencontainers.image.licenses=MIT
