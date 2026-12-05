# Deploying `lexcipher-java` on Kubernetes and OpenShift

A JVM running the agent needs three files in its container:

- `lexcipher-agent.jar`;
- the `liblexcipher_jni.so` that matches the image's libc and CPU (see
  [Containers](../README.md#containers));
- the signed policy, `/etc/lexcipher/policy.bin`.

The first two are ordinary files. The policy is checked before its signature is: if a check
fails, the agent **fails closed** and refuses application cryptography. This page shows which
ways of getting `policy.bin` into a Pod pass those checks. **None of them needs a privileged
Pod or a root DaemonSet.**

## 1. What the loader checks, and why

[`native/src/upstream/loader.rs`](../native/src/upstream/loader.rs) (the same code as the OpenSSL
provider) opens the file and refuses it unless:

| Check | Requirement |
|---|---|
| `open(..., O_NOFOLLOW)` | the path itself is not a symlink |
| `S_ISREG` | a regular file (not a FIFO, socket or device) |
| `st_uid == 0` | owned by root |
| `st_mode & 0o022 == 0` | not writable by its group or by others |

A non-root JVM (UID `1001`, an OpenShift arbitrary UID) can read a root-owned `0644` or `0444`
file. The check looks at the **file's** owner, not at the process's UID.

**Why the signature alone is not enough.** The signature proves that a policy was issued by
you. It does not prove that it is the *current* one. Anyone who can write the file can put back
an older policy with weaker rules, and that file is still validly signed. `lexcipherctl apply`
refuses to install a lower epoch, but that is the installer, not the reader. Requiring a
root-owned, non-writable file means that only something with root on the node, or the
platform itself (image build, kubelet), can change which policy a JVM loads. Relaxing the
checks would turn any compromised non-root process in the Pod into a policy downgrade.

## 2. Which patterns work

| How `policy.bin` reaches the Pod | Privileged at run time? | Passes |
|---|---|---|
| [**In the image**](#3-recommended-in-the-image) (`COPY --chown=0:0 --chmod=0644`) | no: root only at image build | **yes** (recommended) |
| [**`ConfigMap` / `Secret` with `subPath`**](#4-configmap-or-secret-with-subpath) | no: written by the kubelet | **yes** |
| [**`image` volume**](#5-other-read-only-sources) (an OCI image, newer Kubernetes) | no | **yes**, mounted as the directory |
| [**CSI volume**](#5-other-read-only-sources) (for example a secrets-store driver) | no | **yes**, if it presents root-owned, read-only files |
| [**`hostPath`**](#6-hostpath-last-resort) from a node agent | the node agent is | **yes**, where `hostPath` is allowed |
| `ConfigMap` / `Secret` mounted as a **directory** | no | **no**: the files are symlinks into `..data/` |
| non-root `initContainer` copying into an `emptyDir` | no | **no**: the copy is owned by that UID |
| any volume that leaves the file group-writable (`0660`, `0664`) | — | **no** |
| Pods with user namespaces (`hostUsers: false`) | — | **check with `stat`**: with idmapped mounts, root-owned files stay root inside the Pod; without them they appear as `nobody` (65534) and are refused |

CI checks this table on a real cluster (kind): `tests/k8s/run.sh` runs a non-root Pod for the
image, `ConfigMap` + `subPath`, `Secret` + `subPath` + `fsGroup`, an OpenShift-style arbitrary UID
with group `0`, an `image` volume, `hostPath` (root-owned and user-owned), directory-mounted
`ConfigMap`, non-root `emptyDir` copy and `0666` cases. It checks that each one loads the policy
or is refused with the message in [§ 8](#8-checking-inside-a-pod). User namespaces are not
covered: kind on the CI runners cannot start such Pods.

The policy is read once, when the JVM starts ([why](architecture.md)). Rotating a
policy therefore always means a rollout, whichever pattern is used.

## 3. Recommended: in the image

The image build runs as root, so it can produce a root-owned, read-only file. The Pod itself
stays fully unprivileged, and the policy is versioned and scanned with the rest of the image.

```dockerfile
FROM eclipse-temurin:21-jre
# lexcipher-java-<version>-linux-<arch>.tar.gz from the releases (use linux-musl-<arch> on Alpine)
COPY --chown=0:0 --chmod=0644 lexcipher-agent.jar   /usr/share/lexcipher/lexcipher-agent.jar
COPY --chown=0:0 --chmod=0755 liblexcipher_jni.so   /usr/lib/lexcipher/liblexcipher_jni.so
COPY --chown=0:0 --chmod=0644 policy.bin            /etc/lexcipher/policy.bin
COPY app.jar /app/app.jar
ENV JAVA_TOOL_OPTIONS="-javaagent:/usr/share/lexcipher/lexcipher-agent.jar"
USER 1001
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
```

A shared base image with these three files is the usual way to roll this out to many services.
A new policy means a new base image tag and a rollout.

## 4. `ConfigMap` or `Secret` with `subPath`

Use this to change the policy without rebuilding images. The kubelet, which runs as root, writes
the file, and these volumes are read-only: `fsGroup` adds group *read*, never write.

```sh
kubectl create secret generic lexcipher-policy --from-file=policy.bin
```

```yaml
      containers:
        - name: app
          volumeMounts:
            - name: lexcipher-policy
              mountPath: /etc/lexcipher/policy.bin
              subPath: policy.bin          # required: without it the file is a symlink
              readOnly: true
      volumes:
        - name: lexcipher-policy
          secret:
            secretName: lexcipher-policy
            defaultMode: 0444
```

- **`subPath` is required.** A directory mount presents `policy.bin` as a symlink into `..data/`,
  which `O_NOFOLLOW` refuses.
- `subPath` mounts are not updated in place. This doesn't matter here, because the policy is
  read once per JVM: update the Secret, then roll the Deployment.
- A `ConfigMap` works the same way (`binaryData`). Prefer a `Secret` if your RBAC limits who can
  edit Secrets more tightly than ConfigMaps.

## 5. Other read-only sources

- **`image` volumes** mount the contents of an OCI image read-only. Where your cluster supports
  them, publish the policy as a small image (`FROM scratch`, `COPY --chown=0:0 --chmod=0644
  policy.bin /policy.bin`) and mount the volume **as the directory** `/etc/lexcipher`. The files
  are regular files, not symlinks, so they pass the checks.
  - A file `subPath` (`subPath: policy.bin`) fails on containerd with `only directory subpath is
    supported`: Kubernetes defines image volumes as directories only (KEP-4639 leaves single files
    out of scope). To mount just part of a larger image, put the policy in its own directory
    (`/lexcipher/policy.bin`) and use `subPath: lexcipher` with `mountPath: /etc/lexcipher`.
  - Don't work around it with a symlink from `/etc/lexcipher/policy.bin` to the mounted file:
    `O_NOFOLLOW` refuses it. Copying it with a non-root init container fails the owner check.
- **CSI volumes** work when the driver presents root-owned files that are not group- or
  world-writable. Check with `stat` (see [§ 8](#8-checking-inside-a-pod)) before relying on one.

## 6. `hostPath`: last resort

`hostPath` reuses the node's `/etc/lexcipher/policy.bin` (as installed by `lexcipherctl apply`
for the OpenSSL side). Many clusters forbid it: the Pod Security Standard `restricted`, and the
OpenShift `restricted-v2` SCC. Use it only where node-level installation is already the model.
Mount it read-only, and never let the Pod create anything on the host:

```yaml
          volumeMounts:
            - name: lexcipher-policy
              mountPath: /etc/lexcipher/policy.bin
              readOnly: true
      volumes:
        - name: lexcipher-policy
          hostPath:
            path: /etc/lexcipher/policy.bin
            type: File
```

The node agent that installs the policy then has to be secured like any other component with
root on the node. This is the cost the image and Secret patterns avoid.

## 7. Audit events

Audit events go to `lexcipher-auditd` through `/run/lexcipher/audit.sock`. To use a node-level
`lexcipher-auditd`, mount the directory read-only (connecting to a Unix socket does not need a
writable mount). Use `type: Directory`, not `DirectoryOrCreate`, so the Pod cannot create it on
the host:

```yaml
            - name: lexcipher-audit
              mountPath: /run/lexcipher
              readOnly: true
      volumes:
        - name: lexcipher-audit
          hostPath:
            path: /run/lexcipher
            type: Directory
```

The same `hostPath` restrictions apply. Without the socket, the agent still enforces the policy.

## 8. Checking inside a Pod

```sh
# Must print 0:<any> 644 regular file (or 444): owner root, no group/other write.
stat -c '%u:%g %a %F' /etc/lexcipher/policy.bin
# The policy, its profile and epoch, or the reason it was refused.
java -jar /usr/share/lexcipher/lexcipher-agent.jar status
```

| Refusal message | Cause | Fix |
|---|---|---|
| `Too many levels of symbolic links` / `ELOOP` | directory-mounted `ConfigMap` / `Secret` | mount with `subPath` |
| `must be owned by root (uid 1001)` | copied by a non-root container | put it in the image, or use a `Secret` |
| `must be owned by root (uid 65534)` | Pod with user namespaces, no idmapped mounts | put it in the image |
| `is group/world writable (mode 660)` | writable volume or `defaultMode` | `defaultMode: 0444` |

## 9. OpenShift

- Under `restricted-v2`, Pods run with an arbitrary non-root UID and group `0`. A root-owned
  `0644` or `0444` policy is readable by that UID and passes the checks. The image and `Secret`
  patterns work unchanged.
- `hostPath` needs an SCC that allows it. On SELinux-enforcing nodes (RHCOS, EL9) the host file
  also needs a label containers can read (for example `container_file_t`).
