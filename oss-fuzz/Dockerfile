# OSS-Fuzz build image for pqproxy. Copy this folder to
# projects/pqproxy/ in google/oss-fuzz when applying (see README.md here).
# The base image is pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:d7f52f1bdb58aafce18d09c68c4eaf07586fe14cfe24ae6596ebcf0392c3b03f
RUN git clone --depth 1 https://github.com/sullom101/pqproxy $SRC/pqproxy
WORKDIR $SRC/pqproxy
COPY build.sh $SRC/
