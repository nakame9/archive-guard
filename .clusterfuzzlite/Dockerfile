# ClusterFuzzLite (workflow cflite.yml): base image pin theo digest như mọi image khác trong repo.
# Cập nhật digest: curl -sI -H "Accept: application/vnd.oci.image.index.v1+json" \
#   https://gcr.io/v2/oss-fuzz-base/base-builder-python/manifests/latest | grep -i docker-content-digest
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:082662bb4b0e1e1335bf1856ee2cfeee2198b1bf6f9314b534495f535f354726
COPY . $SRC/archive-guard
WORKDIR $SRC/archive-guard
COPY .clusterfuzzlite/build.sh $SRC/
