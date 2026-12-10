// Isolate unavoidable third-party declaration limitations when skipLibCheck:false
// The @digitalbazaar/* packages are JavaScript (allowJs) without bundled .d.ts; their types are any.
// This file provides minimal ambient declarations to satisfy strict compilation without hiding real errors.
declare module "@digitalbazaar/ed25519-multikey";
declare module "@digitalbazaar/data-integrity";
declare module "@digitalbazaar/eddsa-rdfc-2022-cryptosuite";
declare module "@digitalbazaar/vc-bitstring-status-list";
declare module "@digitalbazaar/vc";
declare module "@digitalbazaar/vc-bitstring-status-list-context" {
  const v: unknown;
  export default v;
}
