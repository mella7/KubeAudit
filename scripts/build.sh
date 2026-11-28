#!/bin/bash

IMAGE_NAME="mella7/kubeaudit:latest"

echo "Building Docker image..."
docker build -t $IMAGE_NAME kubeaudit/

echo "Pushing Docker image to Docker Hub..."
docker push $IMAGE_NAME

echo "Docker image pushed: $IMAGE_NAME"
