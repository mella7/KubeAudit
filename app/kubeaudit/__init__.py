"""KubeAudit: a login portal that leaves a signed, ECS-formatted audit trail.

Kept free of imports on purpose: ``kubeaudit.verify`` and ``kubeaudit.useradd``
must run on a bare python3 (an ELK node, an Ansible controller) without Flask.
The web app lives in ``kubeaudit.app``.
"""

__version__ = "2.0.0"
