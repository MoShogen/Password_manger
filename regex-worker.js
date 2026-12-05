"use strict";
self.onmessage = event => {
  try {
    const { pattern, flags, sample } = event.data;
    const expression = new RegExp(pattern, flags);
    const matches = [];
    if (expression.global || expression.sticky) {
      let match;
      while ((match = expression.exec(sample)) !== null) {
        matches.push({ match: match[0], index: match.index, groups: match.slice(1) });
        if (match[0] === "") expression.lastIndex++;
      }
    } else {
      const match = expression.exec(sample);
      if (match) matches.push({ match: match[0], index: match.index, groups: match.slice(1) });
    }
    self.postMessage({ ok: true, matches });
  } catch (error) {
    self.postMessage({ ok: false, error: error.message });
  }
};
