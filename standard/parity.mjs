// Runs the shared vectors with the ESM reference and prints one result per case.
// `standard/conformance.py --parity` compares them with Python and the expected results.
import { readFileSync } from "node:fs";
import {
  ScopeError,
  parseDeviceRef,
  parseProjectPath,
  parseScope,
  parseServiceRef,
  validateProjectTree,
} from "./reference.mjs";

const describe = (scope) => {
  const parents = [];
  for (let item = scope.parent; item; item = item.parent) parents.push(item.uri);
  return { uri: scope.uri, tier: scope.tier, parents };
};

const CHECKS = {
  scope: (value) => describe(parseScope(value)),
  path: (value) => describe(parseProjectPath(value)),
  service: (value) => {
    const ref = parseServiceRef(value);
    return { uri: ref.uri, scope: describe(ref.scope) };
  },
  device: (value) => ({ uri: parseDeviceRef(value).uri }),
  ancestor: ([wider, narrower]) => ({
    ancestor: parseScope(wider).isAncestorOf(parseScope(narrower)),
  }),
  tree: (value) => {
    validateProjectTree(value);
    return { valid: true };
  },
};

function treeWith(base, changes) {
  const tree = structuredClone(base);
  for (const [path, value] of changes) {
    const target = path.slice(0, -1).reduce((node, key) => node[key], tree);
    target[path.at(-1)] = value;
  }
  return tree;
}

const vectors = JSON.parse(readFileSync(process.argv[2], "utf8"));
const results = {};
for (const item of vectors.cases) {
  const input = item.check === "tree" ? treeWith(vectors.tree, item.set) : item.input;
  try {
    results[item.id] = CHECKS[item.check](input);
  } catch (error) {
    results[item.id] =
      error instanceof ScopeError ? { code: error.code } : { crash: String(error) };
  }
}
console.log(JSON.stringify(results));
