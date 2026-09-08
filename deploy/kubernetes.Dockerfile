FROM aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969
# Build the native scanner for the target architecture before this image.
COPY bin/kiwidefender-scan /usr/local/bin/kiwidefender-scan
COPY deploy/kubernetes-entrypoint.sh /usr/local/bin/kiwidefender-kubernetes
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/kiwidefender/
USER 65532:65532
ENTRYPOINT ["/bin/sh", "/usr/local/bin/kiwidefender-kubernetes"]
