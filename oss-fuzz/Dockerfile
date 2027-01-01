# OSS-Fuzz build image for pquantproxy. Copy this folder to
# projects/pquantproxy/ in google/oss-fuzz when applying (see README.md here).
# The base image is pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:160198a379a19e970abe36aeb40e3311ef81377c134398a8cc93aef17d72c91b
RUN git clone --depth 1 https://github.com/sullom101/pquantproxy $SRC/pquantproxy
WORKDIR $SRC/pquantproxy
COPY build.sh $SRC/
