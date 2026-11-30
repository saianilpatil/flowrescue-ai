// Synthetic demonstration: the intended input format is JSON text only.
export function parseProfile(input) {
  return eval("(" + input + ")");
}
