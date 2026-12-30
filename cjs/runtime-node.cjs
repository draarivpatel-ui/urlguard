// Optional Node.js DNS adapter. Only loaded when explicitly imported.
const { lookup } = require('node:dns/promises');

const __reexport___pinned_node_mjs = require('./pinned-node.cjs');
Object.defineProperty(exports, "createPinnedFetch", { enumerable: true, get: () => __reexport___pinned_node_mjs.createPinnedFetch });

/** Resolve A and AAAA records with node:dns. Returns a plain address array. */
async function nodeResolve(hostname) {
  const answers = await lookup(hostname, { all: true, verbatim: true });
  return answers.map((entry) => entry.address);
}



exports.nodeResolve = nodeResolve;
exports.default = nodeResolve;
