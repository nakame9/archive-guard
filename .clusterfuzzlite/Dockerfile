# ClusterFuzzLite (workflow cflite.yml): base image pin theo digest như mọi image khác trong repo.
# Cập nhật digest: curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#   https://gcr.io/v2/oss-fuzz-base/base-builder-python/manifests/latest | grep -i docker-content-digest
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:555fd42d9373f7ca4b3dcc1f2f7c7e38b77c614ebe34a127967e08d83d7f6fae
COPY . $SRC/archive-guard
WORKDIR $SRC/archive-guard
COPY .clusterfuzzlite/build.sh $SRC/
