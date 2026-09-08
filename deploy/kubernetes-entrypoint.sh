#!/bin/sh
set -eu
umask 077
: "${KIWIDEFENDER_INDEX_URL:?Set the central HTTPS index URL}"
: "${KIWIDEFENDER_CLUSTER_ID:?Set a stable cluster ID}"
mkdir -p /state/spool /state/cache /work
cp /credentials/token /work/appliance.token
chmod 600 /work/appliance.token
# All namespaces; only listed resource kinds. No Secret reads or node mutation.
trivy kubernetes --disable-telemetry --skip-version-check \
  --disable-node-collector --image-src remote --scanners vuln,misconfig,rbac \
  --include-kinds pod,replicationcontroller,replicaset,deployment,statefulset,daemonset,job,cronjob,service,ingress,networkpolicy,role,rolebinding,clusterrole,clusterrolebinding,node \
  --report all --format json --list-all-pkgs --parallel 2 --timeout 15m \
  --cache-dir /state/cache --output /work/cluster.json
chmod 600 /work/cluster.json
exec kiwidefender-scan --root= --once \
  --kubernetes-report=/work/cluster.json --cluster-id="$KIWIDEFENDER_CLUSTER_ID" \
  --index-url="$KIWIDEFENDER_INDEX_URL" --token-file=/work/appliance.token \
  --ca-file=/credentials/index-ca.crt --spool-dir=/state/spool
