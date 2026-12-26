# ClusterFuzzLite (workflow cflite.yml): base image pin theo digest như mọi image khác trong repo.
# Cập nhật digest: curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#   https://gcr.io/v2/oss-fuzz-base/base-builder-python/manifests/latest | grep -i docker-content-digest
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:6c53ab0a60763cad8ef18ffa800ec052d5418c0321cd7e851ca8e86358bff3b6
COPY . $SRC/archive-guard
WORKDIR $SRC/archive-guard
COPY .clusterfuzzlite/build.sh $SRC/
