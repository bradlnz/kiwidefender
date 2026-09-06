# Package binaries produced by `make release`; no mutable compiler/base image.
FROM scratch
ARG TARGETARCH
COPY dist/linux_${TARGETARCH}/kiwidefender /kiwidefender
COPY --chown=65532:65532 --chmod=0700 dist/image-data/ /var/lib/kiwidefender/
USER 65532:65532
ENTRYPOINT ["/kiwidefender"]
CMD ["--data-dir=/var/lib/kiwidefender", "--docker-socket="]
