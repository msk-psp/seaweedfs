# Experimental SSE-S3 writes from Linux mounts

`weed mount -sseS3Write` opts a writable mount into SSE-S3 writes and
decrypts SSE-S3 objects on read through the registered S3 gateway. It is off
by default and does not change the separate `-sseS3Read` option.

The Linux kernel enforces the existing owner, group, ACL and mode checks
(`-defaultPermissions` is required); there is no per-UID setting.
The credentials of the mount process authenticate gateway requests. Use
credentials scoped to the mounted S3 prefix, and only share the mount with
clients entitled to use that scoped identity under the filesystem's Unix
permission rules.

Use an HTTPS gateway with IAM enabled that supports the mount-write operation
and a mount path below a bucket root; unauthenticated/anonymous gateway
requests are rejected. Configure the Filer's path placement rule and the
mount's `-collection` identically to a dedicated collection distinct from the
bucket's default collection: the server checks the assigned collection before
uploading data (including for 0-byte creates/truncates) rather than honoring a
client-supplied placement override, and rejects the bucket's default
collection. If configured, the mount's existing `-collectionQuotaMB` is checked
before file growth. It is not a distributed S3 hard limit.

Security boundary: encrypted reads and regular-file content writes go through
the S3 gateway under the mount's AWS credentials, whereas metadata-only
operations (`unlink`, `rename`, `mkdir`, `rmdir`, `chmod`, `chown`, `setxattr`)
are still sent directly to the Filer gRPC service. Only SSE-S3 and unencrypted
regular files are supported; existing SSE-KMS and SSE-C objects are refused.

This prototype buffers regular-file writes per open handle up to 16 MiB
(128 MiB mount-wide staged cap) and publishes the encrypted object once on
`Flush`/`Fsync`/`Release` (or synchronously on `truncate`/`O_TRUNC`), keeping
multi-write sequences O(N) instead of rewriting on every FUSE `Write`. NFS
export and writeback cache are not supported. CSI validation uses a test mount
wrapper to supply flags and credentials; this change does not add a CSI
StorageClass parameter.
