# Kubernetes appliance (private validation)

KiwiDefender's cluster appliance scans accessible resources across all namespaces,
using pinned Trivy 0.74.0 for image vulnerability matching and configuration/RBAC
checks. Native reports keep the cluster, namespace, kind and resource name distinct
in the central index. Open **Kubernetes** in the portal to inspect those reports.

This appliance is under private validation. Do not publish or enable production
scheduling until your isolated cluster checks pass.

1. Build the Linux scanner with `make scanner`, then build the private appliance:

   ```sh
   docker build -f deploy/kubernetes.Dockerfile -t kiwidefender-kubernetes:private .
   ```

   Load this image into each lab node's image store, or use your private registry
   and replace the image reference in `deploy/kubernetes.yaml` with its digest.
   Cross-platform builds need a Linux scanner binary matching the image architecture.

2. Provision a separate appliance token in the central portal's appliance credential
   file. Give each cluster its own appliance identity and stable cluster ID. Use
   the portal's HTTPS ingestion endpoint, reachable from the cluster, and its CA.
   See [fleet setup](fleet.md) for credential provisioning and TLS.

3. Select your **lab** kubeconfig/context explicitly. The manifest creates a
   namespace, read-only service account, 5 GiB PVC and an initially suspended hourly
   CronJob. It requires a default storage class or a configured PVC storage class.

   ```sh
   kubectl --context YOUR_LAB_CONTEXT apply -f deploy/kubernetes.yaml
   kubectl --context YOUR_LAB_CONTEXT -n kiwidefender create configmap kiwidefender-cluster \
     --from-literal=cluster-id=YOUR_CLUSTER_ID \
     --from-literal=index-url=YOUR_HTTPS_INGESTION_URL
   kubectl --context YOUR_LAB_CONTEXT -n kiwidefender create secret generic kiwidefender-cluster-credentials \
     --from-file=token=/private/appliance-token \
     --from-file=index-ca.crt=/private/index-ca.crt
   kubectl --context YOUR_LAB_CONTEXT -n kiwidefender create job \
     --from=cronjob/kiwidefender-cluster kiwidefender-validation
   ```

   Use private files for credentials, not literal tokens in shell history. The
   container runs as UID/GID 65532 with a read-only root filesystem and no added
   capabilities. Its durable delivery spool and vulnerability cache use the PVC.

4. Check the Job result and central portal. Validate identically named workloads
   in two namespaces, image CVEs, configuration findings, unavailable images and
   retries during portal outages. Raw manifests, environment variables and secrets
   are not copied into KiwiDefender's normalized reports. Trivy's temporary report
   remains inside the Job's ephemeral work volume.

5. After validation, enable scheduling explicitly:

   ```sh
   kubectl --context YOUR_LAB_CONTEXT -n kiwidefender patch cronjob kiwidefender-cluster \
     --type=merge -p '{"spec":{"suspend":false}}'
   ```

The account can get/list the resource kinds listed in the manifest. It cannot read
Secrets, execute commands, mutate workloads or launch privileged node collectors.
Node collection is disabled: this scan does **not** inventory every node filesystem
or collect runtime processes and agent calls. Deploy the Linux node appliance for
that evidence. Registry authentication and network access to supported advisory
and image registries must be available; inaccessible resources and unsupported
package ecosystems remain coverage gaps. A whole-cluster scan is bounded to
1,024 input resource entries and 256 normalized artifacts per run and fails if
those limits are exceeded. Larger clusters need explicit partitioning before use.

The adapter accepts Trivy's full `Resources` JSON (`--report all`), not the condensed
summary. See the pinned [Trivy Kubernetes documentation](https://trivy.dev/v0.74/docs/target/kubernetes/)
for upstream coverage and scanner behavior.
