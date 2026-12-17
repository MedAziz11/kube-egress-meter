#!/usr/bin/env bash
set -euo pipefail

ARCH=$(uname -m)
case "$ARCH" in
  aarch64|arm64) BIN_ARCH="arm64" ;;
  x86_64|amd64)  BIN_ARCH="amd64" ;;
  *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

echo "==> [1/4] Installing Docker (if missing)..."
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y docker.io curl
  sudo systemctl enable --now docker
fi
sudo usermod -aG docker "$USER" || true

echo "==> [2/4] Installing kind (${BIN_ARCH})..."
if ! command -v kind >/dev/null 2>&1; then
  curl -fsSL "https://kind.sigs.k8s.io/dl/v0.27.0/kind-linux-${BIN_ARCH}" -o /tmp/kind
  chmod +x /tmp/kind
  sudo mv /tmp/kind /usr/local/bin/kind
fi

echo "==> [3/4] Installing kubectl (${BIN_ARCH})..."
if ! command -v kubectl >/dev/null 2>&1; then
  K8S_VER=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
  curl -fsSL "https://dl.k8s.io/release/${K8S_VER}/bin/linux/${BIN_ARCH}/kubectl" -o /tmp/kubectl
  chmod +x /tmp/kubectl
  sudo mv /tmp/kubectl /usr/local/bin/kubectl
fi

echo "==> [4/4] Creating 2-zone kind cluster 'egress-dev'..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

if ! sudo docker ps >/dev/null 2>&1; then
  sudo systemctl start docker
fi

if ! sudo kind get clusters | grep -qx "egress-dev"; then
  sudo kind create cluster --name egress-dev --config "${REPO_DIR}/kind-config.yaml"
fi

# Export kubeconfig for the current non-root user so `kubectl` and `go run` work without sudo
mkdir -p "$HOME/.kube"
sudo kind get kubeconfig --name egress-dev > "$HOME/.kube/config"
chmod 600 "$HOME/.kube/config"

kubectl label node egress-dev-worker  topology.kubernetes.io/zone=az-a --overwrite
kubectl label node egress-dev-worker2 topology.kubernetes.io/zone=az-b --overwrite

echo "==> Cluster ready!"
kubectl get nodes -L topology.kubernetes.io/zone
