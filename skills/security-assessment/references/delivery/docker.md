# Docker and Compose

Ask of each image and service: is it for production, for development, or for tests? The file that the deployment names decides. A weakness of a development setup counts when it opens the machine of the developer to others.

| Weak pattern | Sound control | No control |
|---|---|---|
| No `USER`, or `USER root` at the end | `USER` with an own account, best as a number; or `user:` in Compose or `runAsNonRoot` in the deployment | `USER` only in an earlier stage: the last `FROM` decides |
| `ARG TOKEN`, `ENV PASSWORD=...`, `RUN echo $KEY > ...` | `RUN --mount=type=secret,id=...` or `--mount=type=ssh` | Deleting the file in a later layer: the earlier one keeps it. `unset` |
| `COPY . .` without `.dockerignore`, so that `.git`, `.env` and keys get in | `.dockerignore`, or copying named folders | `.gitignore`: Docker does not read it |
| `FROM image`, `:latest`, `:3` | `FROM image:3.14.2@sha256:...`, renewed by an update bot | A tag alone, also a long one: it can move |
| `ADD https://...`, `curl ... \| sh` | `ADD --checksum=sha256:...`, or a check of the hash before use | HTTPS alone |
| `/var/run/docker.sock` mounted, `privileged: true`, `pid: host`, `network_mode: host`, `cap_add: [SYS_ADMIN]`, `/` or `/etc` mounted | Only the rights that the service needs; `cap_drop: [ALL]`, `no-new-privileges` | `:ro` on the Docker socket: whoever reaches it controls the machine |
| `ports: "5432:5432"` for a database or an administration page | `"127.0.0.1:5432:5432"`, or no `ports` at all: services of one network reach each other without | `ufw`: Docker passes it by. `EXPOSE` opens nothing |
| `POSTGRES_PASSWORD: postgres` next to an open port | A secret from outside, without a fallback | |

- Build arguments are visible in the history of the image, and in its provenance with `mode=max`. In an earlier stage they stay out of the final image, and still reach a shared build cache.
- With a build started from a pull request, the container file itself is code of the contributor.
- Debug servers (`flask run --debug`, `uvicorn --reload`, `npm run dev`, a debug port) as `CMD` of the image that is deployed.

## How much it matters

Root in a container is a second line of defence: low or medium by itself, more together with a mounted socket, host folders or `privileged`. A base image without a digest is low where the build is done by hand and often renewed, and higher for a release that others install. One finding covers the same pattern in all container files.

## What the repo does not show

- What really runs: `docker inspect --format '{{.Config.User}} {{.HostConfig.Privileged}}' CONTAINER`, or in Kubernetes the `securityContext` of the running pod
- Open ports: `docker ps --format '{{.Names}} {{.Ports}}'` on the host, and the firewall rules of the cloud provider
- Secrets in an image that already exists: `docker history --no-trunc IMAGE`

## Typical false alarms

- An official image that starts as root and changes the account in its entry script, such as `postgres`
- `latest` in a Compose file that only developers start
- A password for a database that lives for the time of a test

## CWE

CWE-250 needless rights, CWE-798 and CWE-538 secrets in layers, CWE-1357 and CWE-494 unpinned or unchecked parts, CWE-668 port or socket open to others, CWE-489 debug server.

Sources: Docker documentation: building best practices, build secrets, provenance attestations, port publishing, packet filtering and firewalls, Engine security, Dockerfile reference for `ADD` (all read December 2026).
