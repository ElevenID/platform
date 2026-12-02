# Single-node K3s development recipes

These recipes prepare the isolated Linux amd64 development node. The full
[development milestone runbook](https://github.com/ElevenID/marty-ui/blob/07e1c687e9749f5bd8a9441e6459610b5f5f30d5/docs/kubernetes-first-milestone.md)
covers application artifact selection, the Helm and OpenBao profiles, and
acceptance. Keep the Kubernetes API behind the existing private administration
path.

- [Cloud-init example](cloud-init.yaml.example) installs the pinned K3s binary,
  installer, and Helm on a disposable node. Set its absolute UTC stop deadline
  and verify the active timer before deploying workloads.
- [K3s](config.yaml) and [Traefik](traefik-config.yaml) settings mirror the
  cloud-init example. The kubeconfig is private, and Kubernetes Secret
  encryption at rest is enabled.
- [IP certificate example](ip-certificate.yaml.example) configures cert-manager
  and Traefik for a public IPv4 trial. Follow the runbook to choose the CA
  account and fill site-specific inputs before use.
- [Redis certificate resources](redis-certificate.yaml) supply TLS for the
  development Redis endpoint. Application workloads receive its public CA
  through their existing chart configuration.

Platform owns these host and cluster recipes. Their five files match the
[application source checkpoint](https://github.com/ElevenID/marty-ui/tree/07e1c687e9749f5bd8a9441e6459610b5f5f30d5/deploy/k3s).
The application copies serve the existing milestone and UI live-reload
runbooks until those consumers adopt the Platform checkpoint. Historical
application releases retain their original files.
