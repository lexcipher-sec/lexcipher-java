# Deploying `lexcipher-java` on Kubernetes and OpenShift

In release builds, [`native/src/upstream/loader.rs`](../native/src/upstream/loader.rs) enforces
strict POSIX checks on `/etc/lexcipher/policy.bin` before verifying its ECDSA P-384 signature.
If any check fails, the agent **fails closed** and refuses application cryptography.

## 1. Filesystem checks enforced by the loader

| Check (`loader.rs`) | Requirement | Common Kubernetes / OpenShift pitfall |
|---|---|---|
| `open(..., O_NOFOLLOW \| O_CLOEXEC)` | Path must **not** be a symlink | Mounting a `ConfigMap` or `Secret` as a directory (`/etc/lexcipher`) projects keys as symlinks (`policy.bin -> ..data/policy.bin`), failing with `ELOOP`. |
| `st_mode & S_IFMT == S_IFREG` | Must be a regular file | FIFOs, sockets, or device nodes are rejected. |
| `st_uid == 0` | Must be owned by `root` (UID `0`) | A non-root `initContainer` (e.g. `runAsUser: 1001` or OpenShift's arbitrary UID) writing `policy.bin` into an `emptyDir` creates a non-root file and is rejected. |
| `st_mode & 0o022 == 0` | Must **not** be group- or world-writable | Volumes mounted with `0660` / `0664` (for example via `fsGroup` or permissive `defaultMode`) are rejected. |

> **Note:** A non-root Java process (e.g. `UID 1001` or an OpenShift arbitrary UID) **can** read a
> `root:root` file with mode `0644` or `0444`. The check inspects the **file's** owner (`fstat`),
> not the JVM process's UID.

---

## 2. Recommended pattern: Node DaemonSet + read-only `hostPath` (or CSI)

Distribute `/etc/lexcipher/policy.bin` onto the Linux nodes as `root:root` with mode `0644`
(via host configuration management or a node DaemonSet running `lexcipherctl apply`), and mount
it read-only into every Java Pod. This also shares the exact same `policy.bin` with
`lexcipher-openssl` processes on the node and pairs naturally with a node-level
`lexcipher-auditd` socket at `/run/lexcipher/audit.sock`.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: java-service
spec:
  replicas: 2
  selector:
    matchLabels:
      app: java-service
  template:
    metadata:
      labels:
        app: java-service
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1001
        runAsGroup: 1001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: registry.example.com/team/java-service:1.0.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          env:
            - name: JAVA_TOOL_OPTIONS
              value: "-javaagent:/usr/share/lexcipher/lexcipher-agent.jar"
          volumeMounts:
            - name: lexcipher-policy
              mountPath: /etc/lexcipher/policy.bin
              readOnly: true
            - name: lexcipher-audit
              mountPath: /run/lexcipher
      volumes:
        - name: lexcipher-policy
          hostPath:
            path: /etc/lexcipher/policy.bin
            type: File
        - name: lexcipher-audit
          hostPath:
            path: /run/lexcipher
            type: DirectoryOrCreate
```

- The agent never extracts native code at run time, so `readOnlyRootFilesystem: true` and
  `noexec` `/tmp` work without extra configuration.
- Bake `lexcipher-agent.jar` and the libc/arch-matching `liblexcipher_jni.so` into the container
  image (see [Containers](../README.md#containers)), or copy them into a read-only/shared volume
  from an `initContainer` and pass `-Dlexcipher.native=/path/liblexcipher_jni.so`.

---

## 3. Alternative: `ConfigMap` or `Secret` with `subPath`

If `hostPath` / CSI mounts are not permitted in your cluster (for example, restricted
PodSecurity / OpenShift namespaces), you can mount `policy.bin` from a binary `ConfigMap` or
`Secret` **only if** you use `subPath` and a non-group-writable `defaultMode`:

```yaml
          volumeMounts:
            - name: lexcipher-policy
              mountPath: /etc/lexcipher/policy.bin
              subPath: policy.bin
              readOnly: true
      volumes:
        - name: lexcipher-policy
          secret:
            secretName: lexcipher-policy
            defaultMode: 0444
```

Caveats to keep in mind:

- **Do not omit `subPath`:** Without `subPath`, Kubernetes mounts `/etc/lexcipher/policy.bin` as
  a symlink into `..data/`, which `O_NOFOLLOW` rejects.
- **Avoid `fsGroup` write bits:** Ensure the mounted file stays `0444` or `0644` (not `0660`).
- **Rollout restarts:** `subPath` mounts do not auto-update in place, and `policy.rs` loads
  `policy.bin` once at JVM start-up (`OnceLock`), so trigger a rolling restart of Deployments
  when rotating to a new policy epoch.

---

## 4. OpenShift notes

- Under OpenShift's default `restricted-v2` SCC, Pods run with an arbitrary non-root UID and
  group `0`. Mode `0444` or `0644` on a `root:root`-owned `policy.bin` allows any arbitrary UID
  to read the policy while keeping `st_uid == 0` and `st_mode & 0o022 == 0`.
- When using `hostPath` on SELinux-enforcing nodes (EL9 / RHCOS), ensure the node file carries a
  container-readable SELinux label (e.g. `container_file_t`) and that the workload's SCC permits
  read-only `hostPath` (or use a CSI driver / `subPath` Secret).

---

## 5. Verifying inside a Pod

```sh
# Must report: 0:0 644 regular file (or 0:0 444 regular file)
stat -c '%u:%g %a %F' /etc/lexcipher/policy.bin

# Confirms the library loads, verifies the P-384 signature, and reports profile + epoch
lexcipher-java status
```
