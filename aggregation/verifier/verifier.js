// The verifier in a browser or in Node. `module` is the compiled WebAssembly file:
//   await WebAssembly.compileStreaming(fetch("checkpoint_verifier.wasm"))

/** The input was checked and refused. Any other error is a failure of the verifier itself. */
export class Refused extends Error {}

function call(exports, name, inputs) {
  inputs.forEach((bytes, i) => {
    const at = exports.input(i, bytes.length);
    new Uint8Array(exports.memory.buffer, at, bytes.length).set(bytes);
  });
  const accepted = exports[name]();
  const text = new TextDecoder().decode(
    new Uint8Array(exports.memory.buffer, exports.output(), exports.output_length()),
  );
  if (accepted !== 1) throw new Refused(text);
  return text;
}

/**
 * Check a network object. Every checkpoint has its own instance of the module.
 * @param {WebAssembly.Module} module
 * @param {Uint8Array} genesis the genesis file
 * @param {Uint8Array} object
 * @returns {Promise<Checkpoint>}
 */
export async function verifyCheckpoint(module, genesis, object) {
  const { exports } = await WebAssembly.instantiate(module);
  return new Checkpoint(exports, call(exports, "verify_checkpoint", [genesis, object]));
}

/** A verified checkpoint. Only `verifyCheckpoint` makes one. */
class Checkpoint {
  #exports;

  constructor(exports, text) {
    this.#exports = exports;
    /** The end states, the genesis digest and the network state, as `checkpoint check` prints them. */
    this.text = text;
  }

  /**
   * Check a raw certificate with its path file. The caller authenticates the certificate.
   * @param {Uint8Array} certificate
   * @param {Uint8Array} path
   * @returns {"matched" | "unchanged interval" | "pending" | "conflict"}
   * @throws {Refused} A reason that begins with "invalid path: " is about the path alone.
   */
  checkCertificate(certificate, path) {
    return call(this.#exports, "check_certificate", [certificate, path]);
  }
}
