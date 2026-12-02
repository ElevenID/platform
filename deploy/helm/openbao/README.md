# OpenBao profile for single-node Kubernetes development

This Platform profile configures the official OpenBao Helm chart with the
authenticated application image that includes the DIDComm plugin. The
[upstream lock](upstream.json) pins the chart version and archive SHA-256.
Keep the reviewed values and generated image override together, with the
override passed last so the Raft server and listener TLS initializer both
use the selected application digest.

Use the [application bootstrap runbook](https://github.com/ElevenID/marty-ui/blob/07e1c687e9749f5bd8a9441e6459610b5f5f30d5/deploy/helm/openbao/README.md)
for signed input selection, fresh namespace preparation, custody of the static
seal key and recovery material, and restart checks. The current bootstrap
command still reads the profile from the application checkout.

With the pinned chart archive and authenticated image override already staged,
lint and render without contacting the cluster.

```sh
helm lint "$CHART_ARCHIVE" --values deploy/helm/openbao/values-k3s-dev.yaml \
  --values "$OPENBAO_IMAGE_VALUES"
helm template openbao "$CHART_ARCHIVE" --namespace marty-dev \
  --values deploy/helm/openbao/values-k3s-dev.yaml --values "$OPENBAO_IMAGE_VALUES"
```

The profile and lock match the
[application source checkpoint](https://github.com/ElevenID/marty-ui/tree/07e1c687e9749f5bd8a9441e6459610b5f5f30d5/deploy/helm/openbao).
Move the bootstrap consumer to a qualified Platform checkpoint before retiring
the application copies. Keep the original release artifacts for historical
verification.
