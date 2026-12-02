"""Tests for 0.9.0 unified identity graph, K8s/cloud IAM, lockout guard, and attack chains."""

from oniops.attack_chains import AttackChainEngine, CredentialContext, check_lockout_safe
from oniops.identity_graph import IdentityGraph


def test_bloodhound_ingest_and_escalation_paths():
    g = IdentityGraph()
    g.ingest_bloodhound({
        "users": [
            {"name": "svc_web@CORP.LOCAL", "hasspn": True, "dontreqpreauth": True, "enabled": True},
        ],
        "groups": [
            {"name": "IT_OPS@CORP.LOCAL"},
            {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True},
        ],
        "cert_templates": [
            {"name": "CorpWebCert", "enrollee_supplies_subject": True, "client_auth": True, "manager_approval": False},
        ],
        "edges": [
            {"from": "svc_web@CORP.LOCAL", "to": "IT_OPS@CORP.LOCAL", "relation": "MemberOf"},
            {"from": "IT_OPS@CORP.LOCAL", "to": "DOMAIN ADMINS@CORP.LOCAL", "relation": "GenericAll"},
        ],
    })
    fids = {f["id"] for f in g.findings}
    assert "ad_kerberoastable_account" in fids
    assert "ad_asrep_roastable_account" in fids
    assert "adcs_esc1_template" in fids

    paths = g.find_escalation_paths("svc_web@CORP.LOCAL")
    assert len(paths) == 1
    assert paths[0]["target"] == "DOMAIN ADMINS@CORP.LOCAL"
    assert paths[0]["hop_count"] == 2


def test_k8s_rbac_and_cloud_iam_unified_graph():
    g = IdentityGraph()
    g.ingest_k8s_rbac([
        {
            "kind": "ClusterRole",
            "metadata": {"name": "ops-super"},
            "rules": [{"verbs": ["*"], "resources": ["secrets"]}],
        },
        {
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "bind-ops"},
            "roleRef": {"kind": "ClusterRole", "name": "ops-super"},
            "subjects": [{"kind": "ServiceAccount", "name": "ci-bot", "namespace": "ci"}],
        },
    ])
    g.ingest_cloud_iam({
        "principals": [
            {"id": "dev-role", "permissions": ["iam:PassRole", "ec2:RunInstances"], "can_assume": ["prod-admin"]},
            {"id": "prod-admin", "roles": ["AdministratorAccess"]},
        ],
        "storage": [{"name": "corp-backups-public", "public": True}],
    }, provider="aws")
    fids = {f["id"] for f in g.findings}
    assert "k8s_wildcard_rbac_role" in fids
    assert "k8s_privileged_role_binding" in fids
    assert "aws_iam_passrole_privesc" in fids
    assert "aws_public_storage_bucket" in fids

    k8s_paths = g.find_escalation_paths("k8s:ServiceAccount:ci/ci-bot")
    assert len(k8s_paths) == 1
    cloud_paths = g.find_escalation_paths("aws:dev-role")
    assert len(cloud_paths) == 1
    assert cloud_paths[0]["target"] == "aws:prod-admin"


def test_lockout_safe_guard_and_attack_chain_engine():
    ok, _ = check_lockout_safe(lockout_threshold=5, attempts_planned=2, prior_failures=1, safety_margin=2)
    assert ok is True
    bad, msg = check_lockout_safe(lockout_threshold=5, attempts_planned=3, prior_failures=1, safety_margin=2)
    assert bad is False
    assert "Refused" in msg

    g = IdentityGraph()
    g.add_node("aws:app-sa", "cloud_principal", provider="aws")
    g.add_node("aws:prod-owner", "role", provider="aws", high_value=True)
    g.add_edge("aws:app-sa", "aws:prod-owner", "AssumeRole")

    eng = AttackChainEngine(g)
    cred = CredentialContext.from_secret(principal="aws:app-sa", kind="token", source_host="10.0.0.20", raw_secret="super-secret-value")
    assert "super-secret-value" not in cred.secret_fingerprint
    eng.add_credential(cred)
    eng.add_foothold(host="10.0.0.20", principal="aws:app-sa", finding_id="F-101", verified=True)
    chains = eng.build_chains()
    assert len(chains) == 1
    assert chains[0]["status"] == "VERIFIED_CHAIN"
    assert chains[0]["target"] == "aws:prod-owner"
