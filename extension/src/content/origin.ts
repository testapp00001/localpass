// Whether this document's real origin is opaque (M-2, 9.4a). A document served with `Content-Security-Policy: sandbox`
// (or a sandboxed frame) has an opaque origin, while `location.origin` still comes from its address. `self.origin` is
// the document's own origin, also from the content script's isolated world (measured in Chrome 9.4a: "null" there,
// with `location.origin` the host's). Such a document never gets a password, a fill or a passkey from LocalPass.

export function opaqueOrigin(): boolean {
  return self.origin === "null";
}
