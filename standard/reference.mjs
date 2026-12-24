// Dependency-free ESM reference parser and validator for wellmanifest/scope v0.7.0.
//
// scope://<domain>/<org>/<project>[/<workspace>[/<user>]]
// service://<scope>[/<service>]  (a scope URI plus exactly one trailing service segment)
// device://<PersonAuth sub>/<device>  (a person's computer; not a scope tier and never a grant)

const DOMAIN_PATTERN = "[a-z0-9][a-z0-9.-]{0,62}";
const LABEL_PATTERN = "[a-z0-9][a-z0-9-]{0,62}";

export const PROJECT_PATH_RE = new RegExp(
  `^(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})(?:/(${LABEL_PATTERN})(?:/(${LABEL_PATTERN}))?)?$`,
);
export const SCOPE_RE = new RegExp(
  `^scope://(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})(?:/(${LABEL_PATTERN})(?:/(${LABEL_PATTERN}))?)?$`,
);
export const SERVICE_RE = new RegExp(
  `^service://(${DOMAIN_PATTERN})/(${LABEL_PATTERN})/(${LABEL_PATTERN})(?:/(${LABEL_PATTERN}))?(?:/(${LABEL_PATTERN}))?/(${LABEL_PATTERN})$`,
);

export const DEVICE_RE = new RegExp(`^device://(pa_[0-9a-f]{24})/(${LABEL_PATTERN})$`);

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

// Both runtimes ignore the same characters around a value. `String.trim()` and
// `str.strip()` differ, for example for U+FEFF and U+001C.
function trimAddress(value) {
  return value.replace(/^[ \t\n\r\f\v]+|[ \t\n\r\f\v]+$/g, "");
}

function trimSecret(value) {
  return value.replace(/^[\s\ufeff\x85\x1c-\x1f]+|[\s\ufeff\x85\x1c-\x1f]+$/g, "");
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

function scopeFromGroups(groups, code) {
  const [domain, org, project, workspace = null, user = null] = groups;
  checkDomain(domain, code);
  checkLabel(org, "org", code);
  checkLabel(project, "project", code);
  if (workspace !== null) checkLabel(workspace, "workspace", code);
  if (user !== null) checkLabel(user, "user", code);
  const scope = { domain, org, project, workspace, user };
  return finalizeScope(scope);
}

function scopeFields([domain, org, project, workspace = null, user = null]) {
  return { domain, org, project, workspace, user };
}

function finalizeScope(scope, includeProjectScope = true) {
  const segments = [scope.domain, scope.org, scope.project];
  if (scope.workspace !== null && scope.workspace !== undefined) segments.push(scope.workspace);
  if (scope.user !== null && scope.user !== undefined) segments.push(scope.user);
  scope.segments = segments;
  scope.tier = segments.length === 5 ? "user" : segments.length === 4 ? "workspace" : "project";
  scope.isProject = scope.tier === "project";
  scope.isWorkspace = scope.tier === "workspace";
  scope.isUser = scope.tier === "user";
  scope.path = segments.join("/");
  scope.projectPath = `${scope.domain}/${scope.org}/${scope.project}`;
  scope.uri = `scope://${scope.path}`;
  scope.parent = scope.isProject
    ? null
    : finalizeScope(scopeFields(segments.slice(0, -1)));
  scope.projectScope = scope.parent
    ? (scope.parent.isProject ? scope.parent : scope.parent.projectScope)
    : includeProjectScope
      ? finalizeScope(scopeFields(segments), false)
      : null;
  scope.isAncestorOf = (other) => {
    if (!other || !Array.isArray(other.segments)) return false;
    return (
      other.segments.length >= segments.length &&
      segments.every((segment, index) => other.segments[index] === segment)
    );
  };
  return scope;
}

export function parseScope(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-URI-001", "Scope must be a string");
  }
  const text = trimAddress(value);
  const match = SCOPE_RE.exec(text);
  if (!match) {
    throw new ScopeError(
      "SCOPE-URI-001",
      `Expected scope://<domain>/<org>/<project>[/<workspace>[/<user>]], got ${value}`,
    );
  }
  return scopeFromGroups(match.slice(1), "SCOPE-URI-001");
}

export function parseServiceRef(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-URI-002", "Service reference must be a string");
  }
  const text = trimAddress(value);
  const match = SERVICE_RE.exec(text);
  if (!match) {
    throw new ScopeError(
      "SCOPE-URI-002",
      `Expected service://<domain>/<org>/<project>[/<workspace>[/<user>]]/<service>, got ${value}`,
    );
  }
  const [, domain, org, project, workspace = null, user = null, service] = match;
  checkLabel(service, "service", "SCOPE-URI-002");
  const scope = scopeFromGroups([domain, org, project, workspace, user], "SCOPE-URI-002");
  return { scope, service, tier: scope.tier, uri: `service://${scope.path}/${service}` };
}

export function parseDeviceRef(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-URI-003", "Device reference must be a string");
  }
  const match = DEVICE_RE.exec(trimAddress(value));
  if (!match) {
    throw new ScopeError("SCOPE-URI-003", `Expected device://<PersonAuth sub>/<device>, got ${value}`);
  }
  const [, account, device] = match;
  checkLabel(device, "device", "SCOPE-URI-003");
  return { account, device, uri: `device://${account}/${device}` };
}

export function parseProjectPath(value) {
  if (typeof value !== "string") {
    throw new ScopeError("SCOPE-PATH-001", "Project path must be a string");
  }
  const text = trimAddress(value);
  if (text.includes("://") || text.startsWith("/") || text.endsWith("/") || text.split("/").includes("..")) {
    throw new ScopeError("SCOPE-PATH-001", `Invalid project path ${value}`);
  }
  const match = PROJECT_PATH_RE.exec(text);
  if (!match) {
    throw new ScopeError(
      "SCOPE-PATH-001",
      `Expected <domain>/<org>/<project>[/<workspace>[/<user>]], got ${value}`,
    );
  }
  return scopeFromGroups(match.slice(1), "SCOPE-PATH-001");
}

function isForbiddenKey(key) {
  const normalized = trimSecret(key).toLowerCase().replace(/-/g, "_");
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
    const trimmed = trimSecret(obj);
    for (const prefix of SECRET_VALUE_PREFIXES) {
      if (trimmed.startsWith(prefix)) {
        throw new ScopeError("SCOPE-SECRET-001", `Secret-like token prefix ${prefix} at ${path}`);
      }
    }
  }
}

const TREE_SCHEMA = "wellmanifest.scope/project-tree/v1";
const REVISION_RE = /^[0-9a-f]{40}$/;
const CREDENTIAL_FIELDS = new Set(["api_key", "username", "password"]);

const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const has = (object, key) => Object.hasOwn(object, key);

function requireThat(condition, code, message) {
  if (!condition) throw new ScopeError(code, message);
}

function validateCredentialRef(ref, path) {
  const code = "SCOPE-SCHEMA-001";
  requireThat(isObject(ref), code, `CredentialRef must be an object at ${path}`);
  const { entry, field, origin } = ref;
  requireThat(typeof entry === "string" && entry, code, `CredentialRef missing entry at ${path}`);
  requireThat(CREDENTIAL_FIELDS.has(field), code, `CredentialRef invalid field at ${path}`);
  requireThat(
    typeof origin === "string" && origin.startsWith("https://"),
    code,
    `CredentialRef requires https:// origin at ${path}`,
  );
  return { entry, origin };
}

function optionalList(value, name, path) {
  if (value === undefined || value === null) return [];
  requireThat(Array.isArray(value), "SCOPE-SCHEMA-001", `${name} must be an array at ${path}`);
  return value;
}

function validateServices(services, scope, path) {
  for (const service of optionalList(services, "services", path)) {
    requireThat(isObject(service), "SCOPE-SCHEMA-001", `service entry malformed at ${path}`);
    const ref = parseServiceRef(service.reference);
    requireThat(
      ref.scope.path === scope.path,
      "SCOPE-BIND-001",
      `service ${ref.uri} does not belong to scope ${scope.uri}`,
    );
    const [source, derived] = ["derived_from_credential_ref", "derived_credential_ref"].map(
      (name) => (service[name] ?? null) === null
        ? null
        : validateCredentialRef(service[name], `${path}.${name}`),
    );
    requireThat(
      !source || !derived || source.entry !== derived.entry || source.origin !== derived.origin,
      "SCOPE-DERIVED-001",
      `derived service ${ref.uri} reuses its source credential entry`,
    );
  }
}

function validateAvailability(node, path) {
  const code = "SCOPE-AVAIL-001";
  if (has(node, "availability")) {
    const status = node.availability;
    requireThat(
      status === "available" || status === "reference",
      code,
      `Unknown availability at ${path}`,
    );
    if (status === "available") {
      requireThat(
        typeof node.revision === "string" && REVISION_RE.test(node.revision),
        code,
        `available project needs an exact commit revision at ${path}`,
      );
      return;
    }
  }
  requireThat(!has(node, "revision"), code, `revision requires 'available' at ${path}`);
}

function matchingScope(node) {
  const scope = parseScope(node.scope);
  const path = parseProjectPath(node.path);
  requireThat(
    scope.path === path.path,
    "SCOPE-PATH-001",
    `path ${node.path} != scope ${node.scope}`,
  );
  return scope;
}

// A workspace narrows exactly its project and a user narrows exactly its workspace.
function validateNarrowerTier(nodes, listName, tier, parent, path) {
  for (const node of optionalList(nodes, listName, path)) {
    requireThat(isObject(node), "SCOPE-SCHEMA-001", `${tier} entry malformed at ${path}`);
    requireThat(
      typeof node[tier] === "string",
      "SCOPE-SCHEMA-001",
      `${tier} must be a string at ${path}`,
    );
    const scope = matchingScope(node);
    requireThat(
      scope.path === `${parent.path}/${node[tier]}`,
      "SCOPE-PATH-001",
      `${tier} ${node[tier]} does not belong to ${parent.path}`,
    );
    validateServices(node.services, scope, scope.path);
    if (tier === "workspace") {
      validateNarrowerTier(node.users, "users", "user", scope, scope.path);
    }
  }
}

export function validateProjectTree(doc) {
  const schemaCode = "SCOPE-SCHEMA-001";
  requireThat(isObject(doc) && doc.schema === TREE_SCHEMA, schemaCode, `Expected ${TREE_SCHEMA}`);
  assertSecretFree(doc);
  requireThat(Array.isArray(doc.domains), schemaCode, "domains must be an array");
  for (const domainNode of doc.domains) {
    requireThat(
      isObject(domainNode) && typeof domainNode.domain === "string",
      schemaCode,
      "domain entry malformed",
    );
    requireThat(Array.isArray(domainNode.orgs), schemaCode, "orgs must be an array");
    for (const orgNode of domainNode.orgs) {
      requireThat(
        isObject(orgNode) && typeof orgNode.org === "string",
        schemaCode,
        "org entry malformed",
      );
      requireThat(Array.isArray(orgNode.projects), schemaCode, "projects must be an array");
      for (const node of orgNode.projects) {
        requireThat(isObject(node), schemaCode, "project entry malformed");
        const scope = matchingScope(node);
        requireThat(
          scope.isProject &&
            node.domain === domainNode.domain &&
            node.org === orgNode.org &&
            node.project === scope.project &&
            scope.domain === domainNode.domain &&
            scope.org === orgNode.org,
          "SCOPE-PATH-001",
          `project entry ${scope.uri} mismatches its tree placement`,
        );
        validateAvailability(node, scope.path);
        const refs = has(node, "credential_refs") ? node.credential_refs : [];
        requireThat(Array.isArray(refs), schemaCode, "credential_refs must be an array");
        refs.forEach((ref, index) =>
          validateCredentialRef(ref, `${scope.path}.credential_refs[${index}]`));
        validateServices(node.services, scope, scope.path);
        validateNarrowerTier(node.workspaces, "workspaces", "workspace", scope, scope.path);
      }
    }
  }
}
