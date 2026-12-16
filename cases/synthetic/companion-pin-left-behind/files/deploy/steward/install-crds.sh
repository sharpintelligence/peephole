#!/bin/sh
set -eu
# The resource definitions must be the ones of the operator in operator.yaml.
STEWARD_VERSION=v2.6.0
kubectl apply --server-side -f "https://github.com/acme-example/steward/releases/download/$STEWARD_VERSION/crds.yaml"
