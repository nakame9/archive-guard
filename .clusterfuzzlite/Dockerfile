# ClusterFuzzLite (workflow cflite.yml): base image pin theo digest như mọi image khác trong repo.
# Cập nhật digest: curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#   https://gcr.io/v2/oss-fuzz-base/base-builder-python/manifests/latest | grep -i docker-content-digest
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:30ece0bc85d3fb059d89931e509c5e3b367434de2fa69a23d83eed61e44fe6f6
COPY . $SRC/archive-guard
WORKDIR $SRC/archive-guard
COPY .clusterfuzzlite/build.sh $SRC/
