#!/bin/bash

# Define the path to the inventory file
INVENTORY_FILE="./ansible/inventory"

# Get current IP addresses of control-node and target-node
CONTROL_NODE_IP=$(hostname -I | awk '{print $1}') # Adjust if control node has a specific NIC
#TARGET_NODE_IP=$(ssh ansible@192.168.166.132 "hostname -I | awk '{print \$1}'")
TARGET_NODE_UP="192.168.166.132"

# Backup the current inventory file
cp $INVENTORY_FILE "${INVENTORY_FILE}.bak"

# Update the inventory file with new IP addresses
cat <<EOL > $INVENTORY_FILE
[control-node]
$CONTROL_NODE_IP control_node_ip=$CONTROL_NODE_IP

[target-node]
$TARGET_NODE_IP target_node_ip=$TARGET_NODE_IP
EOL

echo "Inventory updated:"
cat $INVENTORY_FILE

