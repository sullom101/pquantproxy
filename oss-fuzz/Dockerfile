# OSS-Fuzz build image for pquantproxy. Copy this folder to
# projects/pquantproxy/ in google/oss-fuzz when applying (see README.md here).
# The base image is pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:4b2678ce8b54d4a44f341b067ee3efe52ea67f924d15026913ac965bd16177a0
RUN git clone --depth 1 https://github.com/sullom101/pquantproxy $SRC/pquantproxy
WORKDIR $SRC/pquantproxy
COPY build.sh $SRC/
