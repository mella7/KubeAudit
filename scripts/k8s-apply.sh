#!/bin/bash
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/namespace.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/secret.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/configmap.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/deployment.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/service.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/ingress.yml
kubectl apply -f /home/ansible/KubeAudit/K8s-manifests/horizontal-pod-autoscaler.yml

