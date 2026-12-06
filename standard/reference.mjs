// Dependency-free ESM reference parser and validator for wellmanifest/scope v0.1.0.

const DOMAIN_PATTERN = "[a-z0-9][a-z0-9.-]{0,62}";
const LABEL_PATTERN = "[a-z0-9][a-z0-9-]{0,62}";

export const PROJECT_PATH_RE = new RegExp(`^(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})$`);
export const SCOPE_RE = new RegExp(`^scope://(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})$`);
export const SERVICE_RE = new RegExp(
  `^service://(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})$`
);

export const SECRET_KEYS = new Set([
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
]);

export const ALLOWED_REF_FIELDS = new Set([
  "credential_refs",
  "derived_from_credential_ref",
  "derived_credential_ref",
]);

export const SECRET_VALUE_PREFIXES = [
  "pa_at_",
  "pa_sess_",
  "lk_svc_",
  "lk_sess_",
  "lk_exec_",
  "tmrcpt1.",
  "sk-ant-",
  "sk-",
];

export class ScopeError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "ScopeError";
    this.code = code;
  }
}

function checkDomain(domain, code) {
  if (domain.includes("..") || domain.endsWith(".") || domain.endsWith("-")) {
    throw new ScopeError(code, `Invalid domain segment ${domain}`);
  }
}

function checkLabel(label, name, code) {
  if (label.endsWith("-")) {
    throw new ScopeError(code, `Invalid ${name} segment ${label}`);
  }
}

export function parseScope(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-URI-001", "Scope must be a string");
  }
  const text = value.trim();
  const match = SCOPE_RE.exec(text);
  if (!match) {
    throw new ScopeError("SCOPE-URI-001", `Expected scope://<domain>/<org>/<project>, got ${value}`);
  }
  const [, domain, org, project] = match;
  checkDomain(domain, "SCOPE-URI-001");
  checkLabel(org, "org", "SCOPE-URI-001");
  checkLabel(project, "project", "SCOPE-URI-001");
  return { domain, org, project, projectPath: `${domain}/${org}/${project}`, uri: `scope://${domain}/${org}/${project}` };
}

export function parseServiceRef(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-URI-002", "Service reference must be a string");
  }
  const text = value.trim();
  const match = SERVICE_RE.exec(text);
  if (!match) {
    throw new ScopeError("SCOPE-URI-002", `Expected service://<domain>/<org>/<project>/<service>, got ${value}`);
  }
  const [, domain, org, project, service] = match;
  checkDomain(domain, "SCOPE-URI-002");
  checkLabel(org, "org", "SCOPE-URI-002");
  checkLabel(project, "project", "SCOPE-URI-002");
  checkLabel(service, "service", "SCOPE-URI-002");
  return {
    scope: { domain, org, project, projectPath: `${domain}/${org}/${project}`, uri: `scope://${domain}/${org}/${project}` },
    service,
    uri: `service://${domain}/${org}/${project}/${service}`,
  };
}

export function parseProjectPath(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-PATH-001", "Project path must be a string");
  }
  const text = value.trim();
  if (text.includes("://") || text.startsWith("/") || text.endsWith("/") || text.split("/").includes("..")) {
    throw new ScopeError("SCOPE-PATH-001", `Invalid project path ${value}`);
  }
  const match = PROJECT_PATH_RE.exec(text);
  if (!match) {
    throw new ScopeError("SCOPE-PATH-001", `Expected <domain>/<org>/<project>, got ${value}`);
  }
  const [, domain, org, project] = match;
  checkDomain(domain, "SCOPE-PATH-001");
  checkLabel(org, "org", "SCOPE-PATH-001");
  checkLabel(project, "project", "SCOPE-PATH-001");
  return { domain, org, project, projectPath: `${domain}/${org}/${project}`, uri: `scope://${domain}/${org}/${project}` };
}

function isForbiddenKey(key) {
  const normalized = key.trim().toLowerCase().replace(/-/g, "_");
  if (ALLOWED_REF_FIELDS.has(normalized)) return false;
  return (
    SECRET_KEYS.has(normalized) ||
    normalized.endsWith("_token") ||
    normalized.endsWith("_secret") ||
    normalized.endsWith("_password") ||
    normalized.endsWith("_api_key")
  );
}

export function assertSecretFree(obj, path = "$") {
  if (Array.isArray(obj)) {
    obj.forEach((item, index) => assertSecretFree(item, `${path}[${index}]`));
    return;
  }
  if (obj && typeof obj === "object") {
    for (const [key, value] of Object.entries(obj)) {
      if (isForbiddenKey(key)) {
        throw new ScopeError("SCOPE-SECRET-001", `Forbidden secret key ${key} at ${path}`);
      }
      assertSecretFree(value, `${path}.${key}`);
    }
    return;
  }
  if (typeof obj === "string") {
    const trimmed = obj.trim();
    for (const prefix of SECRET_VALUE_PREFIXES) {
      if (trimmed.startsWith(prefix)) {
        throw new ScopeError("SCOPE-SECRET-001", `Secret-like token prefix ${prefix} at ${path}`);
      }
    }
  }
}
