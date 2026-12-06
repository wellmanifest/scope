"""Dependency-free Python reference parser and validator for wellmanifest/scope v0.1.0."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping

__all__ = [
    "DOMAIN_RE",
    "LABEL_RE",
    "PROJECT_PATH_RE",
    "SCOPE_RE",
    "SERVICE_RE",
    "SECRET_KEYS",
    "SECRET_VALUE_PREFIXES",
    "ALLOWED_REF_FIELDS",
    "Scope",
    "ServiceReference",
    "ScopeError",
    "parse_scope",
    "parse_service_ref",
    "parse_project_path",
    "assert_secret_free",
    "validate_project_tree",
    "validate_service_catalog",
    "validate_scope_binding",
]

DOMAIN_PATTERN = r"[a-z0-9][a-z0-9.-]{0,62}"
LABEL_PATTERN = r"[a-z0-9][a-z0-9-]{0,62}"

DOMAIN_RE = re.compile(rf"^{DOMAIN_PATTERN}$")
LABEL_RE = re.compile(rf"^{LABEL_PATTERN}$")
PROJECT_PATH_RE = re.compile(rf"^({DOMAIN_PATTERN})/({LABEL_PATTERN})/({LABEL_PATTERN})$")
SCOPE_RE = re.compile(rf"^scope://({DOMAIN_PATTERN})/({LABEL_PATTERN})/({LABEL_PATTERN})$")
SERVICE_RE = re.compile(
    rf"^service://({DOMAIN_PATTERN})/({LABEL_PATTERN})/({LABEL_PATTERN})/({LABEL_PATTERN})$"
)

SECRET_KEYS = frozenset(
    {
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "password",
        "privatekey",
        "private_key",
        "secret",
        "session_key",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
    }
)

# Structural pointer fields that carry only {entry, field, origin} (no raw secret values).
ALLOWED_REF_FIELDS = frozenset(
    {
        "credential_refs",
        "derived_from_credential_ref",
        "derived_credential_ref",
    }
)

SECRET_VALUE_PREFIXES = (
    "pa_at_",
    "pa_sess_",
    "lk_svc_",
    "lk_sess_",
    "lk_exec_",
    "tmrcpt1.",
    "sk-ant-",
    "sk-",
)


class ScopeError(ValueError):
    """Structured error carrying a stable SCOPE-* diagnostic code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True, order=True)
class Scope:
    domain: str
    org: str
    project: str

    @property
    def organization(self) -> str:
        return self.org

    @property
    def project_path(self) -> str:
        return f"{self.domain}/{self.org}/{self.project}"

    def __str__(self) -> str:
        return f"scope://{self.domain}/{self.org}/{self.project}"


@dataclass(frozen=True, order=True)
class ServiceReference:
    scope: Scope
    service: str

    def __str__(self) -> str:
        return f"service://{self.scope.domain}/{self.scope.org}/{self.scope.project}/{self.service}"


def _check_domain(domain: str, code: str) -> None:
    if ".." in domain or domain.endswith(".") or domain.endswith("-"):
        raise ScopeError(code, f"Invalid domain segment {domain!r}")


def _check_label(label: str, name: str, code: str) -> None:
    if label.endswith("-"):
        raise ScopeError(code, f"Invalid {name} segment {label!r}")


def parse_scope(value: str) -> Scope:
    if not isinstance(value, str):
        raise ScopeError("SCOPE-URI-001", "Scope must be a string")
    text = value.strip()
    match = SCOPE_RE.fullmatch(text)
    if match is None:
        raise ScopeError(
            "SCOPE-URI-001",
            f"Expected scope://<domain>/<org>/<project>, got {value!r}",
        )
    domain, org, project = match.groups()
    _check_domain(domain, "SCOPE-URI-001")
    _check_label(org, "org", "SCOPE-URI-001")
    _check_label(project, "project", "SCOPE-URI-001")
    return Scope(domain=domain, org=org, project=project)


def parse_service_ref(value: str) -> ServiceReference:
    if not isinstance(value, str):
        raise ScopeError("SCOPE-URI-002", "Service reference must be a string")
    text = value.strip()
    match = SERVICE_RE.fullmatch(text)
    if match is None:
        raise ScopeError(
            "SCOPE-URI-002",
            f"Expected service://<domain>/<org>/<project>/<service>, got {value!r}",
        )
    domain, org, project, service = match.groups()
    _check_domain(domain, "SCOPE-URI-002")
    _check_label(org, "org", "SCOPE-URI-002")
    _check_label(project, "project", "SCOPE-URI-002")
    _check_label(service, "service", "SCOPE-URI-002")
    return ServiceReference(scope=Scope(domain=domain, org=org, project=project), service=service)


def parse_project_path(value: str) -> Scope:
    if not isinstance(value, str):
        raise ScopeError("SCOPE-PATH-001", "Project path must be a string")
    text = value.strip()
    if "://" in text or text.startswith("/") or text.endswith("/") or ".." in text.split("/"):
        raise ScopeError("SCOPE-PATH-001", f"Invalid project path {value!r}")
    match = PROJECT_PATH_RE.fullmatch(text)
    if match is None:
        raise ScopeError(
            "SCOPE-PATH-001",
            f"Expected <domain>/<org>/<project>, got {value!r}",
        )
    domain, org, project = match.groups()
    _check_domain(domain, "SCOPE-PATH-001")
    _check_label(org, "org", "SCOPE-PATH-001")
    _check_label(project, "project", "SCOPE-PATH-001")
    return Scope(domain=domain, org=org, project=project)


def _is_forbidden_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized in ALLOWED_REF_FIELDS:
        return False
    return (
        normalized in SECRET_KEYS
        or normalized.endswith("_token")
        or normalized.endswith("_secret")
        or normalized.endswith("_password")
        or normalized.endswith("_api_key")
    )


def assert_secret_free(obj: Any, path: str = "$") -> None:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if not isinstance(key, str) or _is_forbidden_key(key):
                raise ScopeError(
                    "SCOPE-SECRET-001",
                    f"Forbidden secret key {key!r} at {path}",
                )
            assert_secret_free(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for index, item in enumerate(obj):
            assert_secret_free(item, f"{path}[{index}]")
    elif isinstance(obj, str):
        stripped = obj.strip()
        for prefix in SECRET_VALUE_PREFIXES:
            if stripped.startswith(prefix):
                raise ScopeError(
                    "SCOPE-SECRET-001",
                    f"Secret-like token prefix {prefix!r} at {path}",
                )


def _validate_credential_ref(ref: Mapping[str, Any], path: str) -> tuple[str, str, str]:
    if not isinstance(ref, Mapping):
        raise ScopeError("SCOPE-SCHEMA-001", f"CredentialRef must be an object at {path}")
    entry = ref.get("entry")
    field = ref.get("field")
    origin = ref.get("origin")
    if not isinstance(entry, str) or not entry:
        raise ScopeError("SCOPE-SCHEMA-001", f"CredentialRef missing entry at {path}")
    if field not in {"api_key", "username", "password"}:
        raise ScopeError("SCOPE-SCHEMA-001", f"CredentialRef invalid field {field!r} at {path}")
    if not isinstance(origin, str) or not origin.startswith("https://"):
        raise ScopeError("SCOPE-SCHEMA-001", f"CredentialRef requires https:// origin at {path}")
    return entry, field, origin


def validate_project_tree(doc: Mapping[str, Any]) -> None:
    if not isinstance(doc, Mapping) or doc.get("schema") != "wellmanifest.scope/project-tree/v1":
        raise ScopeError("SCOPE-SCHEMA-001", "Expected schema 'wellmanifest.scope/project-tree/v1'")
    assert_secret_free(doc)
    domains = doc.get("domains")
    if not isinstance(domains, list):
        raise ScopeError("SCOPE-SCHEMA-001", "domains must be an array")
    for d_node in domains:
        if not isinstance(d_node, Mapping) or not isinstance(d_node.get("domain"), str):
            raise ScopeError("SCOPE-SCHEMA-001", "domain entry malformed")
        domain = d_node["domain"]
        orgs = d_node.get("orgs")
        if not isinstance(orgs, list):
            raise ScopeError("SCOPE-SCHEMA-001", f"orgs must be an array for domain {domain}")
        for o_node in orgs:
            if not isinstance(o_node, Mapping) or not isinstance(o_node.get("org"), str):
                raise ScopeError("SCOPE-SCHEMA-001", "org entry malformed")
            org = o_node["org"]
            projects = o_node.get("projects")
            if not isinstance(projects, list):
                raise ScopeError("SCOPE-SCHEMA-001", f"projects must be an array for {domain}/{org}")
            for p_node in projects:
                if not isinstance(p_node, Mapping):
                    raise ScopeError("SCOPE-SCHEMA-001", "project entry malformed")
                scope = parse_scope(p_node.get("scope"))
                path_scope = parse_project_path(p_node.get("path"))
                if scope != path_scope:
                    raise ScopeError("SCOPE-PATH-001", f"path {p_node.get('path')!r} != scope {p_node.get('scope')!r}")
                if p_node.get("domain") != domain or p_node.get("org") != org or p_node.get("project") != scope.project:
                    raise ScopeError("SCOPE-PATH-001", "project domain/org/project fields mismatch tree placement")
                if scope.domain != domain or scope.org != org:
                    raise ScopeError("SCOPE-PATH-001", "scope URI mismatches parent domain/org node")
                for idx, cref in enumerate(p_node.get("credential_refs", [])):
                    _validate_credential_ref(cref, f"$.{scope.project_path}.credential_refs[{idx}]")
                services = p_node.get("services")
                if not isinstance(services, list):
                    raise ScopeError("SCOPE-SCHEMA-001", f"services must be an array in {scope}")
                for s_idx, svc in enumerate(services):
                    if not isinstance(svc, Mapping):
                        raise ScopeError("SCOPE-SCHEMA-001", "service entry malformed")
                    s_ref = parse_service_ref(svc.get("reference"))
                    if s_ref.scope != scope:
                        raise ScopeError(
                            "SCOPE-BIND-001",
                            f"service {s_ref} does not belong to project scope {scope}",
                        )
                    src_ref = svc.get("derived_from_credential_ref")
                    drv_ref = svc.get("derived_credential_ref")
                    if src_ref is not None:
                        src_tuple = _validate_credential_ref(src_ref, f"$.services[{s_idx}].derived_from_credential_ref")
                    else:
                        src_tuple = None
                    if drv_ref is not None:
                        drv_tuple = _validate_credential_ref(drv_ref, f"$.services[{s_idx}].derived_credential_ref")
                    else:
                        drv_tuple = None
                    if src_tuple is not None and drv_tuple is not None:
                        if src_tuple[0] == drv_tuple[0] and src_tuple[2] == drv_tuple[2]:
                            raise ScopeError(
                                "SCOPE-DERIVED-001",
                                f"derived service {s_ref} reuses source credential entry {src_tuple[0]!r}",
                            )


def validate_service_catalog(doc: Mapping[str, Any]) -> None:
    if not isinstance(doc, Mapping) or doc.get("schema") not in {
        "wellmanifest.scope/service-catalog/v1",
        "prepanel.service-catalog/v1",
    }:
        raise ScopeError("SCOPE-SCHEMA-001", "Invalid service catalog schema")
    assert_secret_free(doc)
    services = doc.get("services")
    if not isinstance(services, list):
        raise ScopeError("SCOPE-SCHEMA-001", "services must be an array")
    seen: set[str] = set()
    for svc in services:
        if not isinstance(svc, Mapping):
            raise ScopeError("SCOPE-SCHEMA-001", "service entry must be an object")
        s_ref = parse_service_ref(svc.get("reference"))
        key = str(s_ref)
        if key in seen:
            raise ScopeError("SCOPE-SCHEMA-001", f"Duplicate service reference {key}")
        seen.add(key)


def validate_scope_binding(doc: Mapping[str, Any]) -> None:
    if not isinstance(doc, Mapping) or doc.get("schema") != "wellmanifest.scope/binding/v1":
        raise ScopeError("SCOPE-SCHEMA-001", "Expected schema 'wellmanifest.scope/binding/v1'")
    assert_secret_free(doc)
    top_scope = parse_scope(doc.get("scope"))
    for section in ("custody", "runtime", "delivery"):
        block = doc.get(section)
        if not isinstance(block, Mapping):
            raise ScopeError("SCOPE-SCHEMA-001", f"Missing {section} block")
        block_scope = parse_scope(block.get("scope"))
        if block_scope != top_scope:
            raise ScopeError(
                "SCOPE-BIND-001",
                f"{section}.scope ({block_scope}) differs from binding scope ({top_scope})",
            )
    s_ref = parse_service_ref(doc["delivery"].get("service_ref"))
    if s_ref.scope != top_scope:
        raise ScopeError(
            "SCOPE-BIND-001",
            f"delivery.service_ref ({s_ref}) belongs to {s_ref.scope}, expected {top_scope}",
        )
    consumer = doc.get("consumer")
    if consumer is not None:
        if not isinstance(consumer, Mapping):
            raise ScopeError("SCOPE-SCHEMA-001", "consumer must be an object")
        c_scope = parse_scope(consumer.get("scope"))
        if c_scope != top_scope:
            raise ScopeError(
                "SCOPE-BIND-001",
                f"consumer.scope ({c_scope}) differs from binding scope ({top_scope})",
            )
