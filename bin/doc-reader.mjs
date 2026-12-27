import fsp from "node:fs/promises";
import zlib from "node:zlib";
import { spawnSync } from "node:child_process";

export const DOCUMENT_EXTS = new Set([".docx", ".xlsx", ".pptx", ".pdf"]);

/**
 * O(1)-memory reverse-seek reader for the last N lines of arbitrarily large files.
 */
export async function readTailLines(filePath, tailLines, { lineNumbers = true, maxBytes = 512 * 1024 } = {}) {
  const count = Math.max(1, Math.min(50000, Math.floor(Math.abs(Number(tailLines) || 100))));
  const fh = await fsp.open(filePath, "r");
  try {
    const st = await fh.stat();
    const fileSize = st.size;
    if (fileSize === 0) {
      return { path: filePath, ok: true, binary: false, tailMode: true, startLine: 1, endLine: 0, totalLines: 0, bytes: 0, truncated: false, content: "" };
    }

    const chunkSize = 65536;
    const readCap = Math.min(fileSize, Math.max(maxBytes * 2, 256 * 1024));
    let pos = fileSize;
    let totalRead = 0;
    const chunks = [];
    let newlineCount = 0;

    while (pos > 0 && totalRead < readCap && newlineCount <= count) {
      const toRead = Math.min(chunkSize, pos, readCap - totalRead);
      pos -= toRead;
      const buf = Buffer.allocUnsafe(toRead);
      const { bytesRead } = await fh.read(buf, 0, toRead, pos);
      if (bytesRead <= 0) break;
      const slice = bytesRead === toRead ? buf : buf.subarray(0, bytesRead);
      chunks.unshift(slice);
      totalRead += bytesRead;
      for (let i = 0; i < slice.length; i++) {
        if (slice[i] === 0x0a) newlineCount++;
      }
    }

    const combined = Buffer.concat(chunks);
    // Quick binary check on tail sample
    const sampleLen = Math.min(combined.length, 4096);
    for (let i = 0; i < sampleLen; i++) {
      if (combined[i] === 0) {
        return { path: filePath, ok: true, binary: true, bytes: fileSize, content: `[Binary file: ${fileSize} bytes]` };
      }
    }

    const text = combined.toString("utf8");
    const lines = text.split(/\r?\n/);
    // Drop trailing empty line caused by final newline when slicing from EOF
    const hadTrailingNewline = text.endsWith("\n") && lines.length > 1 && lines[lines.length - 1] === "";
    const effective = hadTrailingNewline ? lines.slice(0, -1) : lines;
    const sliced = effective.slice(-count);

    // If we read the entire file, we know exact 1-based line numbers; otherwise use negative or estimated numbering
    let totalLines = null;
    let startLine = 1;
    if (pos === 0) {
      totalLines = effective.length;
      startLine = Math.max(1, totalLines - sliced.length + 1);
    } else if (fileSize <= 8 * 1024 * 1024) {
      // Fast byte scan for exact total line count on files <= 8 MiB
      const fullBuf = await fsp.readFile(filePath);
      let nl = 0;
      for (let i = 0; i < fullBuf.length; i++) if (fullBuf[i] === 0x0a) nl++;
      totalLines = fullBuf[fullBuf.length - 1] === 0x0a ? nl : nl + 1;
      startLine = Math.max(1, totalLines - sliced.length + 1);
    }

    const formatted = lineNumbers
      ? sliced.map((l, i) => (totalLines !== null ? `${startLine + i}: ${l}` : `-${sliced.length - i}: ${l}`)).join("\n")
      : sliced.join("\n");

    const bufOut = Buffer.from(formatted, "utf8");
    let out = formatted;
    let truncated = false;
    let outBytes = bufOut.length;
    if (outBytes > maxBytes) {
      out = bufOut.subarray(outBytes - maxBytes).toString("utf8");
      outBytes = Buffer.byteLength(out, "utf8");
      truncated = true;
    }

    return {
      path: filePath,
      ok: true,
      binary: false,
      tailMode: true,
      startLine: totalLines !== null ? startLine : -sliced.length,
      endLine: totalLines !== null ? startLine + sliced.length - 1 : -1,
      totalLines: totalLines ?? sliced.length,
      fileBytes: fileSize,
      bytes: outBytes,
      truncated,
      content: out
    };
  } finally {
    await fh.close();
  }
}

function decodeXmlEntities(s) {
  return String(s || "")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)));
}

/**
 * Minimal zero-dependency ZIP reader (Central Directory + STORE/DEFLATE).
 */
export function parseZipEntries(buf) {
  // Locate End of Central Directory (0x06054b50) scanning backwards (up to 65 KiB comment)
  const minPos = Math.max(0, buf.length - 65557);
  let eocdPos = -1;
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) throw new Error("Invalid ZIP archive (EOCD not found)");

  const cdEntries = buf.readUInt16LE(eocdPos + 10);
  const cdOffset = buf.readUInt32LE(eocdPos + 16);
  const entries = new Map();
  let ptr = cdOffset;

  for (let i = 0; i < cdEntries && ptr + 46 <= buf.length; i++) {
    if (buf.readUInt32LE(ptr) !== 0x02014b50) break;
    const method = buf.readUInt16LE(ptr + 10);
    const compSize = buf.readUInt32LE(ptr + 20);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    const localOffset = buf.readUInt32LE(ptr + 42);
    const name = buf.subarray(ptr + 46, ptr + 46 + nameLen).toString("utf8");
    entries.set(name, { name, method, compSize, localOffset });
    ptr += 46 + nameLen + extraLen + commentLen;
  }

  function readEntryText(name) {
    const e = entries.get(name);
    if (!e) return null;
    if (e.localOffset + 30 > buf.length || buf.readUInt32LE(e.localOffset) !== 0x04034b50) return null;
    const lNameLen = buf.readUInt16LE(e.localOffset + 26);
    const lExtraLen = buf.readUInt16LE(e.localOffset + 28);
    const dataStart = e.localOffset + 30 + lNameLen + lExtraLen;
    const comp = buf.subarray(dataStart, dataStart + e.compSize);
    const raw = e.method === 0 ? comp : e.method === 8 ? zlib.inflateRawSync(comp) : null;
    return raw ? raw.toString("utf8") : null;
  }

  return { names: [...entries.keys()], readEntryText };
}

function extractDocx(buf) {
  const zip = parseZipEntries(buf);
  const xml = zip.readEntryText("word/document.xml");
  if (!xml) throw new Error("Missing word/document.xml in DOCX");
  const paragraphs = [];
  const pMatches = xml.match(/<w:p[\s>][\s\S]*?<\/w:p>/g) || [];
  for (const p of pMatches) {
    const texts = [];
    const tRe = /<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>|<w:tab\/>|<w:br\/>/g;
    let m;
    while ((m = tRe.exec(p)) !== null) {
      if (m[0].startsWith("<w:tab")) texts.push("\t");
      else if (m[0].startsWith("<w:br")) texts.push("\n");
      else texts.push(decodeXmlEntities(m[1]));
    }
    const line = texts.join("").trimEnd();
    if (line) paragraphs.push(line);
  }
  return { format: "docx", text: paragraphs.join("\n"), metadata: { paragraphs: paragraphs.length } };
}

function colRefToIndex(ref) {
  const letters = String(ref || "").replace(/\d+/g, "").toUpperCase();
  let n = 0;
  for (let i = 0; i < letters.length; i++) n = n * 26 + (letters.charCodeAt(i) - 64);
  return Math.max(0, n - 1);
}

function extractXlsx(buf, { sheet = "" } = {}) {
  const zip = parseZipEntries(buf);
  const sharedStrings = [];
  const ssXml = zip.readEntryText("xl/sharedStrings.xml");
  if (ssXml) {
    const siRe = /<si[\s>][\s\S]*?<\/si>/g;
    let m;
    while ((m = siRe.exec(ssXml)) !== null) {
      const tParts = [];
      const tRe = /<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g;
      let tm;
      while ((tm = tRe.exec(m[0])) !== null) tParts.push(decodeXmlEntities(tm[1]));
      sharedStrings.push(tParts.join(""));
    }
  }

  const wbXml = zip.readEntryText("xl/workbook.xml") || "";
  const sheetInfos = [];
  const sheetRe = /<sheet\s+[^>]*name="([^"]+)"[^>]*\/?>/g;
  let sm;
  let idx = 1;
  while ((sm = sheetRe.exec(wbXml)) !== null) {
    sheetInfos.push({ index: idx, name: decodeXmlEntities(sm[1]), path: `xl/worksheets/sheet${idx}.xml` });
    idx++;
  }
  if (sheetInfos.length === 0) {
    const found = zip.names.filter((n) => /^xl\/worksheets\/sheet\d+\.xml$/.test(n)).sort();
    found.forEach((p, i) => sheetInfos.push({ index: i + 1, name: `Sheet${i + 1}`, path: p }));
  }

  const targetSheets = sheet
    ? sheetInfos.filter((s) => s.name.toLowerCase() === String(sheet).toLowerCase() || String(s.index) === String(sheet))
    : sheetInfos;
  const sections = [];
  let totalRows = 0;

  for (const s of targetSheets) {
    const xml = zip.readEntryText(s.path);
    if (!xml) continue;
    const rows = [];
    const rowRe = /<row[\s>][\s\S]*?<\/row>/g;
    let rm;
    while ((rm = rowRe.exec(xml)) !== null) {
      const cells = [];
      const cellRe = /<c\s+([^>]*)>([\s\S]*?)<\/c>/g;
      let cm;
      while ((cm = cellRe.exec(rm[0])) !== null) {
        const attrs = cm[1];
        const inner = cm[2];
        const refMatch = /r="([A-Z]+\d+)"/i.exec(attrs);
        const typeMatch = /t="([^"]+)"/.exec(attrs);
        const colIdx = refMatch ? colRefToIndex(refMatch[1]) : cells.length;
        const type = typeMatch ? typeMatch[1] : "";
        let val = "";
        if (type === "inlineStr") {
          const tMatch = /<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/.exec(inner);
          val = tMatch ? decodeXmlEntities(tMatch[1]) : "";
        } else {
          const vMatch = /<v>([\s\S]*?)<\/v>/.exec(inner);
          if (vMatch) {
            const rawV = decodeXmlEntities(vMatch[1]);
            val = type === "s" ? (sharedStrings[Number(rawV)] ?? rawV) : rawV;
          }
        }
        while (cells.length < colIdx) cells.push("");
        cells[colIdx] = val.replace(/\r?\n/g, " ");
      }
      if (cells.some((c) => c !== "")) rows.push(cells);
    }
    totalRows += rows.length;
    const lines = [`## Sheet: ${s.name} (${rows.length} rows)`];
    for (let r = 0; r < rows.length; r++) {
      lines.push(`| ${rows[r].map((c) => c.replace(/\|/g, "\\|")).join(" | ")} |`);
      if (r === 0 && rows.length > 1) {
        lines.push(`| ${rows[r].map(() => "---").join(" | ")} |`);
      }
    }
    sections.push(lines.join("\n"));
  }

  return {
    format: "xlsx",
    text: sections.join("\n\n"),
    metadata: { sheets: sheetInfos.map((s) => s.name), extractedSheets: targetSheets.map((s) => s.name), totalRows }
  };
}

function extractPptx(buf) {
  const zip = parseZipEntries(buf);
  const slidePaths = zip.names
    .filter((n) => /^ppt\/slides\/slide\d+\.xml$/.test(n))
    .sort((a, b) => Number(a.match(/(\d+)\.xml$/)[1]) - Number(b.match(/(\d+)\.xml$/)[1]));
  const slides = [];
  for (let i = 0; i < slidePaths.length; i++) {
    const xml = zip.readEntryText(slidePaths[i]) || "";
    const parts = [];
    const tRe = /<a:t>([\s\S]*?)<\/a:t>/g;
    let m;
    while ((m = tRe.exec(xml)) !== null) parts.push(decodeXmlEntities(m[1]));
    slides.push(`--- Slide ${i + 1} ---\n${parts.join(" ").trim()}`);
  }
  return { format: "pptx", text: slides.join("\n\n"), metadata: { slides: slidePaths.length } };
}

function extractPdf(filePath, buf) {
  // Fast native poppler pdftotext when installed
  const r = spawnSync("pdftotext", ["-layout", filePath, "-"], { encoding: "utf8", timeout: 8000, maxBuffer: 8 * 1024 * 1024, windowsHide: true });
  if (!r.error && r.status === 0 && r.stdout && r.stdout.trim()) {
    const pages = r.stdout.split("\f").length;
    return { format: "pdf", engine: "pdftotext", text: r.stdout.trimEnd(), metadata: { pages } };
  }
  // Zero-dependency fallback: scan uncompressed & FlateDecode PDF streams for Tj/TJ text operators
  const raw = buf.toString("latin1");
  const texts = [];
  const streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  const extractOps = (content) => {
    const tjRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g;
    let m;
    while ((m = tjRe.exec(content)) !== null) {
      const cleaned = m[1].replace(/\\([()\\])/g, "$1").replace(/\\n/g, "\n").replace(/\\r/g, "").replace(/\\t/g, "\t");
      if (cleaned.trim()) texts.push(cleaned);
    }
    const arrRe = /\[([\s\S]*?)\]\s*TJ/g;
    while ((m = arrRe.exec(content)) !== null) {
      const segs = [];
      const sRe = /\(([^()\\]*(?:\\.[^()\\]*)*)\)/g;
      let sm;
      while ((sm = sRe.exec(m[1])) !== null) segs.push(sm[1].replace(/\\([()\\])/g, "$1"));
      if (segs.length) texts.push(segs.join(""));
    }
  };
  let sm;
  while ((sm = streamRe.exec(raw)) !== null) {
    const chunk = Buffer.from(sm[1], "latin1");
    try {
      const inflated = zlib.inflateSync(chunk).toString("latin1");
      extractOps(inflated);
    } catch {
      extractOps(sm[1]);
    }
  }
  if (texts.length === 0) extractOps(raw);
  return { format: "pdf", engine: "builtin-pdf", text: texts.join("\n"), metadata: { extractedSegments: texts.length } };
}

export function extractDocumentText(filePath, ext, buf, { sheet = "" } = {}) {
  const lower = String(ext || "").toLowerCase();
  if (lower === ".docx") return extractDocx(buf);
  if (lower === ".xlsx") return extractXlsx(buf, { sheet });
  if (lower === ".pptx") return extractPptx(buf);
  if (lower === ".pdf") return extractPdf(filePath, buf);
  return null;
}
