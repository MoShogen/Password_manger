"use strict";
self.onmessage = event => {
  try {
    const { pattern, flags, sample } = event.data || {};
    const input = String(pattern || "") + String(flags || "") + String(sample || "");
    if (new TextEncoder().encode(input).byteLength > 1024 * 1024) throw new Error("Combined input exceeds the 1 MB safety limit");
    const expression = new RegExp(pattern, flags);
    const matches = [];
    if (expression.global || expression.sticky) {
      let match;
      while ((match = expression.exec(sample)) !== null && matches.length < 500) {
        matches.push({ match: match[0], index: match.index, groups: match.slice(1) });
        if (match[0] === "") expression.lastIndex++;
      }
    } else {
      const match = expression.exec(sample);
      if (match) matches.push({ match: match[0], index: match.index, groups: match.slice(1) });
    }
    self.postMessage({ ok: true, matches, truncated: matches.length === 500 });
  } catch (error) {
    self.postMessage({ ok: false, error: error.message });
  }
};
