#!/bin/bash

NAMESPACE=kubeaudit-namespace

echo "Creating namespace..."
kubectl apply -f k8s-manifests/namespace.yml

echo "Deploying Flask app..."
kubectl apply -f k8s-manifests/

echo "Deployment and service created. Access the app via the LoadBalancer IP."
kubectl get service -n $NAMESPACE
