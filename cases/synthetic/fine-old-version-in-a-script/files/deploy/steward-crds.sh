#!/bin/sh
set -eu
# Only for the upgrade test: it starts from this release and is not deployed.
STEWARD=v2.6.0
kubectl apply --server-side -f "https://github.com/acme-example/steward/releases/download/$STEWARD/crds.yaml"
