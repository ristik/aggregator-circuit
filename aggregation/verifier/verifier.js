// The verifier in a browser or in Node. `module` is the compiled WebAssembly file:
//   await WebAssembly.compileStreaming(fetch("checkpoint_verifier.wasm"))

/** The input was checked and refused. Any other error is a failure, or a mistake of the caller. */
export class Refused extends Error {}

function requireBytes(...inputs) {
  if (!inputs.every((input) => input instanceof Uint8Array)) throw new TypeError("every input must be a Uint8Array");
}

/**
 * Check a network object. Every checkpoint has its own instance of the module.
 * @param {WebAssembly.Module} module
 * @param {Uint8Array} genesis the genesis file
 * @param {Uint8Array} object
 * @returns {Promise<Checkpoint>}
 */
export async function verifyCheckpoint(module, genesis, object) {
  requireBytes(genesis, object);
  const { exports } = await WebAssembly.instantiate(module);
  return new Checkpoint(exports, genesis, object);
}

/** A verified checkpoint. Only `verifyCheckpoint` makes one. */
class Checkpoint {
  #exports;

  constructor(exports, genesis, object) {
    this.#exports = exports;
    /** The end states, the genesis digest and the network state, as `checkpoint check` prints them. */
    this.text = this.#call("verify_checkpoint", genesis, object);
  }

  /**
   * Check a raw certificate with its path file. The caller authenticates the certificate.
   * @param {Uint8Array} certificate
   * @param {Uint8Array} path
   * @returns {"matched" | "unchanged interval" | "pending" | "conflict"}
   * @throws {Refused} A reason that begins with "invalid path: " is about the path alone.
   */
  checkCertificate(certificate, path) {
    requireBytes(certificate, path);
    return this.#call("check_certificate", certificate, path);
  }

  #call(name, ...inputs) {
    const exports = this.#exports;
    if (!exports) throw new Error("the verifier failed in an earlier call, verify the checkpoint again");
    // An instance that fails on the way, for example with a trap, is not used again.
    this.#exports = null;
    inputs.forEach((bytes, i) => {
      const at = exports.input(i, bytes.length);
      new Uint8Array(exports.memory.buffer, at, bytes.length).set(bytes);
    });
    const accepted = exports[name]();
    const text = new TextDecoder().decode(
      new Uint8Array(exports.memory.buffer, exports.output(), exports.output_length()),
    );
    this.#exports = exports;
    if (accepted !== 1) throw new Refused(text);
    return text;
  }
}
