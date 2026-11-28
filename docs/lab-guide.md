# Lab guide: two RHEL 9 VMs

This rebuilds the original university setup: one VM for the Elastic Stack,
one for a single-node Kubernetes cluster, both configured by Ansible.

## 1. Virtual machines

| | ELK node | Kubernetes node |
| --- | --- | --- |
| OS | RHEL 9.x (Rocky or Alma 9 work too) | same |
| vCPU / RAM | 2 / 6 GB | 2 / 4 GB |
| Disk | 40 GB | 30 GB |
| Network | static IP on the same subnet as the other node | same |

RHEL needs a subscription for the package repositories; the free
[Red Hat Developer Subscription](https://developers.redhat.com/articles/faqs-no-cost-red-hat-enterprise-linux)
covers this. Both VMs need outbound HTTPS to `artifacts.elastic.co`,
`pkgs.k8s.io`, `download.docker.com`, `raw.githubusercontent.com`,
`github.com` and `ghcr.io`.

On each VM create the automation user and give it your key:

```bash
sudo useradd -m ansible
echo 'ansible ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/ansible
sudo chmod 440 /etc/sudoers.d/ansible
# from your workstation
ssh-copy-id ansible@<vm-ip>
```

The hardening role turns SSH passwords off and refuses to run if the key is
missing, so do this first.

## 2. Controller

Any Linux or macOS machine with Python 3.10+ (the ELK VM itself works, as in
the original project):

```bash
python3 -m pip install --user ansible-core
cd ansible
ansible-galaxy collection install -r requirements.yml
cp inventory/hosts.example.yml inventory/hosts.yml
cp inventory/group_vars/all/vault.example.yml inventory/group_vars/all/vault.yml
```

Edit `inventory/hosts.yml` with the two IPs. Fill `vault.yml` with long random
values, then encrypt it:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(24))'   # once per value
ansible-vault encrypt inventory/group_vars/all/vault.yml
ansible all -m ping
```

Other settings (versions, retention, who may reach Kibana) are in
`inventory/group_vars/all/main.yml`. Restrict `admin_cidrs` to your own
network.

## 3. Build

```bash
ansible-playbook site.yml --ask-vault-pass
```

Roughly 20 minutes the first time. It is idempotent, so run it again after
any change. To redo one layer: `--tags hardening`, `--tags elk`,
`--tags kubernetes` or `--tags app`.

At the end it prints the app and Kibana URLs.

## 4. Use and verify

- App: `http://<k8s-ip>:30080`, users `admin` and `bob` with the vault passwords.
- Kibana: `https://<elk-ip>:5601`, user `auditor` (read-only) or `elastic`.
  The certificate is signed by the lab CA in `ansible/.secrets/pki/ca.crt`;
  import it in your browser or accept the warning.
- Generate traffic from your workstation:

  ```bash
  TARGET=http://<k8s-ip>:30080 DEMO_ADMIN_PASSWORD=... DEMO_VIEWER_PASSWORD=... \
    python3 scripts/simulate_traffic.py
  ```

- Check the trail:

  ```bash
  ansible-playbook playbooks/verify-audit-trail.yml --ask-vault-pass
  ```

- See the cluster audit itself, for example:

  ```bash
  kubectl -n kubeaudit get secret          # shows up as a Secrets read
  kubectl -n kubeaudit exec deploy/kubeaudit -- id   # shows up as pods/exec
  ```

## Troubleshooting

**Pods stuck in `ContainerCreating` with SELinux denials.** Check
`ausearch -m avc -ts recent`. If your CNI or storage needs it, set
`selinux_state: permissive` in the inventory and rerun `--tags hardening`.
Record that as an accepted risk; it is what the 2024 version did by default.

**Pod-to-service traffic times out.** firewalld is dropping it. The role trusts
the pod and service CIDRs; if you changed them, rerun `--tags kubernetes`. As
a last resort `kubernetes_firewalld: false` turns firewalld handling off for
the Kubernetes node.

**No events in Kibana.** In order:

```bash
kubectl -n logging logs ds/filebeat | grep -i -E 'error|logstash'   # can it connect?
sudo journalctl -u logstash -n 50                                    # on the ELK node
sudo firewall-cmd --list-rich-rules                                  # 5044 open for the k8s IP?
```

**HPA shows `<unknown>`.** metrics-server needs the kubelet serving
certificate approved. Rerun `--tags kubernetes`, which approves pending
kubelet-serving CSRs from node identities only.

**Rotating the app users.** Change the passwords in the vault, delete
`ansible/.secrets/k8s/users.json` and rerun `--tags app`. The Secret's name
changes with its content, so the pods roll automatically.
