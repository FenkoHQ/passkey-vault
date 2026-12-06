# strfry has no official container image. This builds a pinned release
# and adds Python for the write-policy plugin.
ARG ALPINE_VERSION=3.22

FROM alpine:${ALPINE_VERSION} AS build
ARG STRFRY_REF=1.1.3

RUN apk add --no-cache \
      linux-headers git g++ make perl pkgconfig libtool ca-certificates \
      openssl-dev zlib-dev lmdb-dev flatbuffers-dev libsecp256k1-dev zstd-dev

RUN git clone --branch "${STRFRY_REF}" --depth 1 https://github.com/hoytech/strfry /build \
 && cd /build \
 && git submodule update --init \
 && make setup-golpe \
 && make -j4

FROM alpine:${ALPINE_VERSION}

RUN apk add --no-cache lmdb flatbuffers libsecp256k1 libb2 zstd openssl python3 \
 && adduser -D -h /app strfry \
 && mkdir -p /app/strfry-db \
 && chown strfry:strfry /app/strfry-db

COPY --from=build /build/strfry /app/strfry

USER strfry
WORKDIR /app
EXPOSE 7777

ENTRYPOINT ["/app/strfry"]
CMD ["relay"]
