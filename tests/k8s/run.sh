#!/usr/bin/env bash
# Kubernetes (kind): which ways of delivering /etc/lexcipher/policy.bin pass the loader's checks
# (O_NOFOLLOW, regular file, owner root, not group/world writable). See docs/kubernetes.md.
#
#   tests/k8s/run.sh            CI only: creates a kind cluster, needs docker, kind and kubectl.
#
# The library is built WITHOUT the dev features (release loader: real owner checks, fixed path
# /etc/lexcipher/policy.bin) but with the TEST-ONLY anchors. It is never shipped.
set -euo pipefail
cd "$(dirname "$0")/../.."
W=target/k8s
CLUSTER=${CLUSTER:-lexcipher-k8s}
NODE_IMAGE=${NODE_IMAGE:?kindest/node image}
IMG=localhost/lexcipher-k8s-test:1
IMG_POLICY=localhost/lexcipher-policy-artifact:1
IMG_BAKED=localhost/lexcipher-k8s-test-baked:1
rm -rf "$W" && mkdir -p "$W/ctx"

# --- artifacts ------------------------------------------------------------------------------
cp target/release/liblexcipher_jni.so agent/target/lexcipher-agent.jar "$W/ctx/"
lexcipherctl build tests/policies/strict.yaml --out "$W/policy.bin" \
  --sign-key tests/keys/TEST-ONLY-policy-signing.pem >/dev/null
cp "$W/policy.bin" "$W/ctx/"
cat > "$W/ctx/Dockerfile" <<'DF'
FROM docker.io/library/eclipse-temurin:21-jre
COPY --chown=0:0 --chmod=0644 lexcipher-agent.jar /opt/lexcipher/lexcipher-agent.jar
COPY --chown=0:0 --chmod=0755 liblexcipher_jni.so /opt/lexcipher/liblexcipher_jni.so
USER 1001
DF
docker build -q -t "$IMG" "$W/ctx" >/dev/null
# The recommended pattern: the policy in the image, root-owned, 0644.
printf 'FROM %s\nUSER 0\nCOPY --chown=0:0 --chmod=0644 policy.bin /etc/lexcipher/policy.bin\nUSER 1001\n' "$IMG" \
  > "$W/ctx/Dockerfile.baked"
docker build -q -t "$IMG_BAKED" -f "$W/ctx/Dockerfile.baked" "$W/ctx" >/dev/null
# An OCI image that holds only the policy, for an `image` volume.
printf 'FROM scratch\nCOPY --chown=0:0 --chmod=0644 policy.bin /policy.bin\n' > "$W/ctx/Dockerfile.artifact"
docker build -q -t "$IMG_POLICY" -f "$W/ctx/Dockerfile.artifact" "$W/ctx" >/dev/null

# --- cluster --------------------------------------------------------------------------------
cat > "$W/kind.yaml" <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
featureGates: { ImageVolume: true }
KIND
kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --config "$W/kind.yaml" --wait 120s
trap 'kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT
kind load docker-image --name "$CLUSTER" "$IMG" "$IMG_BAKED" "$IMG_POLICY"
# hostPath sources on the node: as `lexcipherctl apply` installs it (root, 0644), and owned by 1001.
NODE=$CLUSTER-control-plane
docker exec "$NODE" mkdir -p /srv/lexcipher/root /srv/lexcipher/user
docker cp "$W/ctx/policy.bin" "$NODE:/srv/lexcipher/root/policy.bin"
docker cp "$W/ctx/policy.bin" "$NODE:/srv/lexcipher/user/policy.bin"
docker exec "$NODE" sh -c 'chown 0:0 /srv/lexcipher/root/policy.bin && chmod 0644 /srv/lexcipher/root/policy.bin && chown 1001:1001 /srv/lexcipher/user/policy.bin && chmod 0644 /srv/lexcipher/user/policy.bin'
kubectl create configmap lexcipher-policy --from-file=policy.bin="$W/policy.bin"
kubectl create secret generic lexcipher-policy --from-file=policy.bin="$W/policy.bin"

# As in docs/kubernetes.md § 8. Without -javaagent: the agent would also put this jar on the
# boot class path, and running it again with -jar then loads its classes twice.
STATUS='["java", "-Dlexcipher.native=/opt/lexcipher/liblexcipher_jni.so", "-jar", "/opt/lexcipher/lexcipher-agent.jar", "status"]'

# pod <name> <image> <extra pod-spec YAML (indented 2)> <extra container YAML (indented 6)> [extra securityContext fields]
# RUN_AS=<uid> pod ... runs the Pod as another UID (default 1001).
pod() {
  cat <<YAML | kubectl apply -f - >/dev/null || echo "  !!  $1: rejected by the API server"
apiVersion: v1
kind: Pod
metadata: { name: $1 }
spec:
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: ${RUN_AS:-1001}, ${5:-} seccompProfile: { type: RuntimeDefault } }
$3
  containers:
    - name: app
      image: $2
      imagePullPolicy: Never
      command: $STATUS
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
$4
YAML
}

fail=0
# expect <name> <expected text in the status output>
expect() {
  local phase="" i
  for i in $(seq 1 90); do
    phase=$(kubectl get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  local out; out=$(kubectl logs "$1" 2>&1 || true)
  if grep -qF -- "$2" <<<"$out"; then
    printf '  ok  %-26s %-9s %s\n' "$1" "$phase" "$(grep -m1 -E 'policy ok|no valid policy' <<<"$out")"
  else
    printf '  XX  %-26s %-9s expected "%s"\n' "$1" "$phase" "$2"
    sed 's/^/        /' <<<"$out" | head -8
    kubectl describe pod "$1" | tail -15 | sed 's/^/        /'
    fail=1
  fi
}

# 1. Policy in the image (recommended).
pod baked "$IMG_BAKED" "" ""
# 2. ConfigMap with subPath, read-only, 0444.
pod configmap-subpath "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"
# 3. Secret with subPath and fsGroup (group read only, never write).
pod secret-subpath-fsgroup "$IMG" "  volumes: [{ name: p, secret: { secretName: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]" \
  "fsGroup: 2000,"
# 4. ConfigMap mounted as a directory: policy.bin is a symlink into ..data/.
pod configmap-directory "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher, readOnly: true }]"
# 5. A non-root init container copies the policy into an emptyDir: owned by uid 1001.
pod emptydir-nonroot-copy "$IMG" "  volumes: [{ name: p, emptyDir: {} }, { name: src, secret: { secretName: lexcipher-policy } }]
  initContainers:
    - name: copy
      image: $IMG
      imagePullPolicy: Never
      command: [\"sh\", \"-c\", \"cp /src/policy.bin /etc/lexcipher/policy.bin && chmod 0644 /etc/lexcipher/policy.bin\"]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
      volumeMounts: [{ name: p, mountPath: /etc/lexcipher }, { name: src, mountPath: /src, readOnly: true }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher, readOnly: true }]"
# 6. A group/world-writable mode.
pod configmap-subpath-0666 "$IMG" "  volumes: [{ name: p, configMap: { name: lexcipher-policy, defaultMode: 0666 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"

# 7. hostPath, root-owned 0644 on the node (last resort, see the docs).
pod hostpath-root "$IMG" "  volumes: [{ name: p, hostPath: { path: /srv/lexcipher/root/policy.bin, type: File } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, readOnly: true }]"
# 8. hostPath, but the node file is owned by a non-root user.
pod hostpath-nonroot-owner "$IMG" "  volumes: [{ name: p, hostPath: { path: /srv/lexcipher/user/policy.bin, type: File } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, readOnly: true }]"
# 9. OpenShift restricted-v2 style: arbitrary UID, group 0.
RUN_AS=1000680000 pod arbitrary-uid-gid0 "$IMG" "  volumes: [{ name: p, secret: { secretName: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]" \
  "runAsGroup: 0, fsGroup: 1000680000,"
# 10. `image` volume: an OCI image that holds only the policy.
pod image-volume "$IMG" "  volumes: [{ name: p, image: { reference: $IMG_POLICY, pullPolicy: Never } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"
# 11-12. User namespaces (hostUsers: false): which owner does the loader see?
pod userns-baked "$IMG_BAKED" "  hostUsers: false" ""
pod userns-secret-subpath "$IMG" "  hostUsers: false
  volumes: [{ name: p, secret: { secretName: lexcipher-policy, defaultMode: 0444 } }]" \
  "      volumeMounts: [{ name: p, mountPath: /etc/lexcipher/policy.bin, subPath: policy.bin, readOnly: true }]"

echo "== kind $(kubectl version -o json | python3 -c 'import sys,json;print(json.load(sys.stdin)["serverVersion"]["gitVersion"])'): policy.bin delivery"
expect baked                   "policy ok profile="
expect configmap-subpath       "policy ok profile="
expect secret-subpath-fsgroup  "policy ok profile="
expect configmap-directory     "Too many levels of symbolic links"
expect emptydir-nonroot-copy   "must be owned by root (uid 1001)"
expect configmap-subpath-0666  "is group/world writable (mode"
expect hostpath-root           "policy ok profile="
expect hostpath-nonroot-owner  "must be owned by root (uid 1001)"
expect arbitrary-uid-gid0      "policy ok profile="
expect image-volume            "policy ok profile="
expect userns-baked            "policy ok profile="
expect userns-secret-subpath   "policy ok profile="
exit $fail
