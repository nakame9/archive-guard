# ClusterFuzzLite (workflow cflite.yml): base image pin theo digest như mọi image khác trong repo.
# Cập nhật digest: curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#   https://gcr.io/v2/oss-fuzz-base/base-builder-python/manifests/latest | grep -i docker-content-digest
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:0a99205a0f4be030a6fe64ac4f698156cd34a61f763acb195f9f410dfe254cff
COPY . $SRC/archive-guard
WORKDIR $SRC/archive-guard
COPY .clusterfuzzlite/build.sh $SRC/
