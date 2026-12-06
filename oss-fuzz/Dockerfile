# OSS-Fuzz build image for pquantproxy. Copy this folder to
# projects/pquantproxy/ in google/oss-fuzz when applying (see README.md here).
# The base image is pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:162c1abb9cd23dfb408f5756519a6d120f8f109b44f468343976dc1508fcc5ad
RUN git clone --depth 1 https://github.com/sullom101/pquantproxy $SRC/pquantproxy
WORKDIR $SRC/pquantproxy
COPY build.sh $SRC/
