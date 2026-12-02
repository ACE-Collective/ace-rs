# syntax=docker/dockerfile:1
#
# docker/postgres/Dockerfile on PostgreSQL 19, for #27's measurement only (docs/measurements/task-cost.md,
# *PostgreSQL 19 against 18*). compose.yaml doesn't use it: `compose` beside this writes a copy
# of compose.yaml whose postgres service builds this, for a fresh e2e stack.
#
FROM postgres:19.0-alpine3.24

ADD --checksum=sha256:cac0b10c360f05b2d521200105ba3697e773d4cd3731f5a915a7e37ebe0bea85 \
    https://github.com/pgvector/pgvector/archive/refs/tags/v0.8.7.tar.gz /tmp/pgvector-0.8.7.tar.gz
# with_llvm=no: the extension's JIT bitcode would need the clang the server was built with, and a
# distance function gains nothing from being inlined into a JIT-compiled expression here
RUN apk add --no-cache --virtual .pgvector-build build-base \
    && tar -xzf /tmp/pgvector-0.8.7.tar.gz -C /tmp \
    && make -C /tmp/pgvector-0.8.7 OPTFLAGS="" with_llvm=no \
    && make -C /tmp/pgvector-0.8.7 OPTFLAGS="" with_llvm=no install \
    && install -D -m 644 /tmp/pgvector-0.8.7/LICENSE /usr/local/share/doc/pgvector/LICENSE \
    && rm -rf /tmp/pgvector-0.8.7 /tmp/pgvector-0.8.7.tar.gz \
    && apk del .pgvector-build
