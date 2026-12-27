/**
 * Fast, zero-dependency fuzzy match diagnostics and character-level diff generator
 * for `turbo_edit` mismatch errors. Designed to locate the closest candidate block
 * in <3ms even on 10,000-line files so the AI can self-correct in 1 round-trip.
 */

function tokenizeLine(line) {
  return String(line || "").trim().toLowerCase().split(/[^a-z0-9_]+/).filter((t) => t.length >= 2);
}

function charSimilarity(a, b) {
  if (a === b) return 1;
  if (!a || !b) return 0;
  // Cap edit-distance matrix on huge blocks by sampling or comparing line-by-line
  const s1 = a.length > 1200 ? a.slice(0, 1200) : a;
  const s2 = b.length > 1200 ? b.slice(0, 1200) : b;
  const m = s1.length;
  const n = s2.length;
  let prev = new Uint16Array(n + 1);
  let curr = new Uint16Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    const c1 = s1.charCodeAt(i - 1);
    for (let j = 1; j <= n; j++) {
      const cost = c1 === s2.charCodeAt(j - 1) ? 0 : 1;
      const del = prev[j] + 1;
      const ins = curr[j - 1] + 1;
      const sub = prev[j - 1] + cost;
      curr[j] = del < ins ? (del < sub ? del : sub) : (ins < sub ? ins : sub);
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  const dist = prev[n];
  return Math.max(0, 1 - dist / Math.max(m, n));
}

function buildCharDiff(expected, actual) {
  const a = String(expected || "").slice(0, 600);
  const b = String(actual || "").slice(0, 600);
  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) prefix++;
  let suffix = 0;
  while (suffix < minLen - prefix && a[a.length - 1 - suffix] === b[b.length - 1 - suffix]) suffix++;
  const pre = a.slice(0, prefix);
  const rem = a.slice(prefix, a.length - suffix);
  const add = b.slice(prefix, b.length - suffix);
  const suf = suffix > 0 ? a.slice(a.length - suffix) : "";
  const preClip = pre.length > 48 ? "…" + pre.slice(-48) : pre;
  const sufClip = suf.length > 48 ? suf.slice(0, 48) + "…" : suf;
  return `${preClip}${rem ? `{-${rem}-}` : ""}${add ? `{+${add}+}` : ""}${sufClip}`;
}

function detectMismatchHints(expected, actual) {
  const hints = [];
  if (expected.includes("\r\n") !== actual.includes("\r\n")) hints.push("line endings differ (CRLF vs LF)");
  if (expected.replace(/\t/g, "  ") === actual.replace(/\t/g, "  ") && expected !== actual) hints.push("tabs vs spaces indentation mismatch");
  if (expected.replace(/[ \t]+$/gm, "") === actual.replace(/[ \t]+$/gm, "") && expected !== actual) hints.push("trailing whitespace differs");
  if (expected.replace(/\s+/g, " ").trim() === actual.replace(/\s+/g, " ").trim() && expected !== actual) hints.push("whitespace/indentation differs only");
  if (expected.toLowerCase() === actual.toLowerCase() && expected !== actual) hints.push("character casing differs");
  return hints;
}

export function findClosestMatch(content, needle) {
  const fileText = String(content || "");
  const target = String(needle || "");
  if (!fileText || !target) return null;

  const fileLines = fileText.split(/\r?\n/);
  const needleLines = target.split(/\r?\n/);
  const winLen = Math.max(1, needleLines.length);

  // Build token set from needle for O(N) candidate line scoring
  const needleTokens = new Set();
  for (const nl of needleLines) {
    for (const tok of tokenizeLine(nl)) needleTokens.add(tok);
  }
  const firstNonEmpty = needleLines.find((l) => l.trim().length > 0)?.trim().toLowerCase() || target.trim().toLowerCase();

  // Score every starting position cheaply by token overlap / substring hit
  const candidates = [];
  const maxStart = Math.max(0, fileLines.length - winLen);
  for (let i = 0; i <= maxStart; i++) {
    let score = 0;
    const end = Math.min(fileLines.length, i + winLen);
    for (let j = i; j < end; j++) {
      const fl = fileLines[j].trim().toLowerCase();
      if (!fl) continue;
      if (firstNonEmpty && (fl.includes(firstNonEmpty.slice(0, 24)) || firstNonEmpty.includes(fl.slice(0, 24)))) {
        score += 3;
      }
      if (needleTokens.size > 0) {
        for (const tok of tokenizeLine(fl)) {
          if (needleTokens.has(tok)) score += 1;
        }
      }
    }
    if (score > 0 || fileLines.length <= 200) {
      candidates.push({ start: i, score });
    }
  }

  candidates.sort((a, b) => b.score - a.score);
  const top = candidates.slice(0, 12);
  if (top.length === 0) return null;

  let best = null;
  for (const c of top) {
    const snippet = fileLines.slice(c.start, c.start + winLen).join("\n");
    const sim = charSimilarity(target, snippet);
    if (!best || sim > best.sim) {
      best = {
        startLine: c.start + 1,
        endLine: Math.min(fileLines.length, c.start + winLen),
        sim,
        snippet
      };
    }
  }

  if (!best || best.sim < 0.35) return null;
  return {
    startLine: best.startLine,
    endLine: best.endLine,
    similarity: Math.round(best.sim * 100),
    snippet: best.snippet.slice(0, 800),
    charDiff: buildCharDiff(target, best.snippet),
    hints: detectMismatchHints(target, best.snippet)
  };
}
