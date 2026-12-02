"""Module 8 stage 6 deployment: Tor is the darkweb worker's only way out (compose file, tor image, Kubernetes).

Reads the files in the repository; no Docker and no cluster. ``docker compose config`` and ``make k8s-validate``
check the syntax; these tests check the isolation itself.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
K8S_BASE = ROOT / "deploy" / "k8s" / "base"
PRIVATE_V4 = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8"}


def load_all(path: Path) -> list[dict[str, Any]]:
    return [doc for doc in yaml.safe_load_all(path.read_text()) if doc]


def network_names(service: dict[str, Any]) -> set[str]:
    return set(service.get("networks") or [])  # a list, or a mapping keyed by network name


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "docker-compose.yml").read_text())


# --------------------------------------------------------------------------- docker compose


def test_tor_and_the_darkweb_worker_exist_only_under_the_darkweb_profile(compose):
    services = compose["services"]
    assert services["tor"]["profiles"] == ["darkweb"] and services["darkweb-worker"]["profiles"] == ["darkweb"]
    on_darkweb = {name for name, s in services.items() if "darkweb" in network_names(s)}
    on_tor_egress = {name for name, s in services.items() if "tor-egress" in network_names(s)}
    assert on_darkweb == {"tor", "darkweb-worker"} and on_tor_egress == {"tor"}


def test_the_darkweb_worker_has_no_app_network_and_no_route_out(compose):
    worker = compose["services"]["darkweb-worker"]
    assert network_names(worker) == {"darkweb", "data"}  # no `app`: no internet, no api, no keycloak
    networks = compose["networks"]
    assert networks["darkweb"]["internal"] is True and networks["data"]["internal"] is True
    assert "ports" not in worker and worker["read_only"] is True and worker["cap_drop"] == ["ALL"]
    assert worker["user"] == "10001:10001" and "no-new-privileges:true" in worker["security_opt"]
    assert worker["environment"]["SENTINEL_DARKWEB_PROXY_URL"] == "socks5h://tor:9050"
    assert worker["environment"]["SENTINEL_VAULT_TOKEN"] == ""
    command = worker["command"]
    assert command[command.index("-Q") + 1] == "darkweb"


def test_tor_runs_unprivileged_and_publishes_nothing(compose):
    tor = compose["services"]["tor"]
    assert network_names(tor) == {"darkweb", "tor-egress"} and "ports" not in tor
    assert tor["user"] == "10050:10050" and tor["read_only"] is True and tor["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in tor["security_opt"]
    assert compose["networks"]["tor-egress"] in ({}, None) or not compose["networks"]["tor-egress"].get("internal")


def test_no_other_service_consumes_the_darkweb_queue_or_knows_the_proxy(compose):
    for name, service in compose["services"].items():
        if name == "darkweb-worker":
            continue
        command = service.get("command") or []
        if isinstance(command, list) and "-Q" in command:
            assert "darkweb" not in command[command.index("-Q") + 1].split(","), name
        assert "SENTINEL_DARKWEB_PROXY_URL" not in (service.get("environment") or {}), name


# --------------------------------------------------------------------------- tor image


def test_torrc_allows_onion_traffic_only_and_opens_no_other_port():
    options: dict[str, str] = {}
    for line in (ROOT / "deploy" / "tor" / "torrc").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, _, value = line.partition(" ")
            options[name] = value.strip()
    assert options["SocksPort"] == "0.0.0.0:9050 OnionTrafficOnly"
    assert options["SafeSocks"] == "1" and options["ClientOnly"] == "1"
    for port in ("DNSPort", "ControlPort", "TransPort", "NATDPort", "HTTPTunnelPort", "ORPort", "ExtORPort"):
        assert port not in options


def test_torrc_names_no_host_so_tor_needs_no_dns():
    # RG-06c: the tor pod has no DNS in Kubernetes. torrc(5) of the packaged tor: clients bootstrap from the default
    # directory authorities and hard-coded FallbackDirs, both given as ipv4address:dirport; Address and the
    # ServerDNS* options are server options. So no option here may name a host or replace those defaults.
    options: dict[str, str] = {}
    for line in (ROOT / "deploy" / "tor" / "torrc").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, _, value = line.partition(" ")
            options[name] = value.strip()
    hostname_options = ("Address", "Bridge", "UseBridges", "DirAuthority", "AlternateDirAuthority", "FallbackDir")
    proxies = ("Socks4Proxy", "Socks5Proxy", "HTTPSProxy", "HTTPProxy", "TCPProxy", "OutboundBindAddress")
    assert not set(options) & {*hostname_options, *proxies}
    assert options.get("UseDefaultFallbackDirs", "1") == "1"
    assert options["SocksPort"].split()[0] == "0.0.0.0:9050"  # an IP literal, nothing to resolve
    assert not any(name.startswith("ServerDNS") for name in options)


def test_the_tor_image_is_pinned_and_non_root():
    dockerfile = (ROOT / "deploy" / "tor" / "Dockerfile").read_text()
    assert "debian:trixie-slim@sha256:" in dockerfile
    assert "apt-get install -y --no-install-recommends tor;" in dockerfile
    assert "\nUSER 10050:10050\n" in dockerfile


# --------------------------------------------------------------------------- Kubernetes


def matches(selector: dict[str, Any], labels: dict[str, str]) -> bool:
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, operator, values = expr["key"], expr["operator"], expr.get("values") or []
        if (
            (operator == "In" and labels.get(key) not in values)
            or (operator == "NotIn" and labels.get(key) in values)
            or (operator == "Exists" and key not in labels)
            or (operator == "DoesNotExist" and key in labels)
        ):
            return False
    return True


@pytest.fixture(scope="module")
def k8s() -> dict[tuple[str, str], dict[str, Any]]:
    docs: dict[tuple[str, str], dict[str, Any]] = {}
    for path in sorted(K8S_BASE.glob("*.yaml")):
        if path.name == "kustomization.yaml":
            continue
        for doc in load_all(path):
            docs[(doc["kind"], doc["metadata"]["name"])] = doc
    return docs


def pod_labels(k8s, name: str) -> dict[str, str]:
    return k8s[("Deployment", name)]["spec"]["template"]["metadata"]["labels"]


def policies_for(k8s, labels: dict[str, str], policy_type: str) -> dict[str, dict[str, Any]]:
    return {
        name: doc["spec"]
        for (kind, name), doc in k8s.items()
        if kind == "NetworkPolicy"
        and policy_type in doc["spec"]["policyTypes"]
        and matches(doc["spec"]["podSelector"], labels)
    }


def test_the_darkweb_worker_may_reach_tor_and_its_two_data_stores_only(k8s):
    egress = policies_for(k8s, pod_labels(k8s, "darkweb-worker"), "Egress")
    assert set(egress) == {"default-deny-all", "darkweb-worker-egress"}  # not allow-dns, not the egress proxy
    rules = egress["darkweb-worker-egress"]["egress"]
    allowed = set()
    for rule in rules:
        [peer] = rule["to"]
        assert "ipBlock" not in peer
        target = peer["podSelector"]["matchLabels"]
        [port] = rule["ports"]
        allowed.add((target.get("app.kubernetes.io/component") or target["sentinelcti.io/datastore"], port["port"]))
    assert allowed == {("tor", 9050), ("postgres", 5432), ("redis", 6379)}


def test_every_other_pod_keeps_dns(k8s):
    for name in ("api", "worker", "regional-worker", "media-worker", "beat", "web"):
        assert "allow-dns" in policies_for(k8s, pod_labels(k8s, name), "Egress"), name
    for name in ("darkweb-worker", "tor"):  # RG-06c: neither the worker nor tor can reach kube-dns
        assert pod_labels(k8s, name)["sentinelcti.io/no-dns"] == "true", name
        assert "allow-dns" not in policies_for(k8s, pod_labels(k8s, name), "Egress"), name


def test_tor_accepts_only_the_darkweb_worker_and_reaches_only_public_addresses(k8s):
    labels = pod_labels(k8s, "tor")
    ingress = policies_for(k8s, labels, "Ingress")
    assert set(ingress) == {"default-deny-all", "tor-ingress"}
    [rule] = ingress["tor-ingress"]["ingress"]
    assert rule["ports"] == [{"protocol": "TCP", "port": 9050}]
    assert matches(rule["from"][0]["podSelector"], pod_labels(k8s, "darkweb-worker"))
    assert not matches(rule["from"][0]["podSelector"], pod_labels(k8s, "regional-worker"))

    egress = policies_for(k8s, labels, "Egress")
    assert set(egress) == {"default-deny-all", "tor-egress-internet"}  # no allow-dns (RG-06c)
    [rule] = egress["tor-egress-internet"]["egress"]
    v4, v6 = (peer["ipBlock"] for peer in rule["to"])
    assert v4["cidr"] == "0.0.0.0/0" and set(v4["except"]) == PRIVATE_V4
    assert v6["cidr"] == "::/0" and {"fc00::/7", "fe80::/10", "::1/128"} <= set(v6["except"])
    assert rule["ports"] == [{"protocol": "TCP"}]  # any port: relays listen where they like


def test_the_darkweb_worker_pod_cannot_resolve_names_and_finds_tor_by_service_variables(k8s):
    deployment = k8s[("Deployment", "darkweb-worker")]
    spec = deployment["spec"]["template"]["spec"]
    assert deployment["spec"]["replicas"] == 0
    assert spec["dnsPolicy"] == "None" and spec["dnsConfig"] == {"nameservers": ["127.0.0.1"]}
    assert spec["enableServiceLinks"] is True and spec["automountServiceAccountToken"] is False
    [container] = spec["containers"]
    env = {e["name"]: e.get("value") for e in container["env"]}
    assert env["SENTINEL_DARKWEB_PROXY_URL"] == "socks5h://$(TOR_SERVICE_HOST):$(TOR_SERVICE_PORT)"
    assert env["SENTINEL_VAULT_TOKEN"] == ""
    assert "--queues=darkweb" in container["args"]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert spec["serviceAccountName"] == "sentinel-darkweb"
    vault_binding = (ROOT / "deploy" / "vault" / "k8s-auth.sh").read_text()
    assert "sentinel-darkweb" not in vault_binding and "sentinel-tor" not in vault_binding
    regional = k8s[("Deployment", "regional-worker")]["spec"]["template"]["spec"]["containers"][0]["args"]
    assert "--queues=regional" in regional


def test_tor_is_off_by_default_non_root_and_has_its_service(k8s):
    deployment = k8s[("Deployment", "tor")]
    assert deployment["spec"]["replicas"] == 0
    spec = deployment["spec"]["template"]["spec"]
    # RG-06c: no cluster DNS either; a lookup fails at once (nothing listens on 127.0.0.1:53) instead of hanging
    assert spec["dnsPolicy"] == "None" and spec["dnsConfig"] == {"nameservers": ["127.0.0.1"]}
    assert deployment["spec"]["selector"]["matchLabels"] == {
        "app.kubernetes.io/name": "sentinelcti",
        "app.kubernetes.io/component": "tor",
    }
    [container] = deployment["spec"]["template"]["spec"]["containers"]
    context = container["securityContext"]
    assert context["runAsUser"] == 10050 and context["readOnlyRootFilesystem"] is True
    assert context["capabilities"] == {"drop": ["ALL"]} and context["allowPrivilegeEscalation"] is False
    service = k8s[("Service", "tor")]["spec"]
    assert service["ports"] == [{"name": "socks", "port": 9050, "targetPort": "socks", "protocol": "TCP"}]


def test_the_prod_patch_keeps_the_tor_rule_when_it_replaces_the_egress_list():
    docs = {doc["kind"]: doc for doc in load_all(ROOT / "deploy" / "k8s" / "overlays" / "prod" / "darkweb-patch.yaml")}
    rules = docs["NetworkPolicy"]["spec"]["egress"]
    assert rules[0]["to"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "tor"
    assert all(peer["ipBlock"]["cidr"].endswith("/32") for rule in rules[1:] for peer in rule["to"])
    assert {alias["ip"] for alias in docs["Deployment"]["spec"]["template"]["spec"]["hostAliases"]}
