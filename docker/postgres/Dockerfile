# syntax=docker/dockerfile:1
#
# ace-rs's Postgres (PLAN.md 7.11): the stack's pinned Postgres with pgvector, which the search index's
# embeddings need; the extension is three files beside the server's own. pgvector is built from its
# release tarball, pinned by hash, with the base image's compiler flags and no -march=native, so the
# image runs on any CPU of its architecture. A new major version keeps its data in a directory of its
# own on the volume (/var/lib/postgresql/<major>/docker), and won't start beside an older one's, so an
# existing volume is moved across once (README.md, *Moving the database to a new major version*).
FROM postgres:18.7-alpine3.24

ADD --checksum=sha256:69f4019389af05dc1c9548deb8628e62878e6e207c03907f2b8af2016472cdaa \
    https://github.com/pgvector/pgvector/archive/refs/tags/v0.8.2.tar.gz /tmp/pgvector-0.8.2.tar.gz
# with_llvm=no: the extension's JIT bitcode would need the clang the server was built with, and a
# distance function gains nothing from being inlined into a JIT-compiled expression here
RUN apk add --no-cache --virtual .pgvector-build build-base \
    && tar -xzf /tmp/pgvector-0.8.2.tar.gz -C /tmp \
    && make -C /tmp/pgvector-0.8.2 OPTFLAGS="" with_llvm=no \
    && make -C /tmp/pgvector-0.8.2 OPTFLAGS="" with_llvm=no install \
    && install -D -m 644 /tmp/pgvector-0.8.2/LICENSE /usr/local/share/doc/pgvector/LICENSE \
    && rm -rf /tmp/pgvector-0.8.2 /tmp/pgvector-0.8.2.tar.gz \
    && apk del .pgvector-build
