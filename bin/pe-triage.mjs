#!/usr/bin/env node
/**
 * pe-triage: static PE triage heuristics (no execution).
 *
 * Usage:
 *   node pe-triage.mjs <file> [--json]
 *
 * Flags (each is a heuristic, not a verdict):
 *   - sections with read+write+execute permission (RWX)
 *   - sections with entropy >= 7.2 (packed/encrypted data)
 *   - entry point outside .text (packer trick)
 *   - imports of debugger / process-injection / dynamic-resolution APIs
 *   - imports of registry-persistence APIs
 *
 * Exit codes: 0 = parsed (findings may exist), 1 = not a PE / unreadable.
 */
import fs from "node:fs";
import { pathToFileURL } from "node:url";

const SENSITIVE_APIS = {
  debugger: ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "OutputDebugStringW", "NtSetInformationThread"],
  injection: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext"],
  dynamic_resolve: ["LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress"],
  execution: ["WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW"],
  persistence: ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA", "CreateServiceW"],
  anti_vm: ["GlobalMemoryStatusEx", "GetSystemFirmwareTable", "EnumSystemFirmwareTables"],
};

function u16(b, o) { return b.readUInt16LE(o); }
function u32(b, o) { return b.readUInt32LE(o); }
function u64(b, o) { return Number(b.readBigUInt64LE(o)); }

function entropy(buf) {
  if (!buf.length) return 0;
  const freq = new Array(256).fill(0);
  for (const x of buf) freq[x]++;
  let e = 0;
  for (const c of freq) if (c) { const p = c / buf.length; e -= p * Math.log2(p); }
  return e;
}

export function triage(path) {
  const b = fs.readFileSync(path);
  if (b.length < 0x40 || b.toString("ascii", 0, 2) !== "MZ") throw new Error("not PE: no MZ");
  const peOff = u32(b, 0x3c);
  if (peOff + 24 > b.length || b.readUInt32LE(peOff) !== 0x00004550) throw new Error("not PE: bad PE signature");

  const coff = peOff + 4;
  const machine = u16(b, coff);
  const nsec = u16(b, coff + 2);
  const optSize = u16(b, coff + 16);
  const opt = coff + 20;
  const magic = u16(b, opt);
  const pe32plus = magic === 0x20b;
  const entry = u32(b, opt + 16);
  const imageBase = pe32plus ? u64(b, opt + 24) : u32(b, opt + 28);
  const ddOff = opt + (pe32plus ? 112 : 96);
  const impRva = u32(b, ddOff + 8);
  const tlsRva = u32(b, ddOff + 9 * 8);

  const sections = [];
  const secTab = opt + optSize;
  for (let i = 0; i < nsec; i++) {
    const s = secTab + i * 40;
    if (s + 40 > b.length) break;
    const rawPtr = u32(b, s + 20);
    const rawSize = u32(b, s + 16);
    const raw = b.subarray(rawPtr, Math.min(b.length, rawPtr + rawSize));
    sections.push({
      name: b.toString("ascii", s, s + 8).replace(/\0+$/, ""),
      vsize: u32(b, s + 8),
      vaddr: u32(b, s + 12),
      rawSize,
      rawPtr,
      chars: u32(b, s + 36),
      entropy: Number(entropy(raw).toFixed(2)),
    });
  }

  const rvaToOff = (rva) => {
    for (const s of sections) {
      if (rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.rawSize)) return rva - s.vaddr + s.rawPtr;
    }
    return -1;
  };

  const importedFns = [];
  const dlls = [];
  let o = impRva ? rvaToOff(impRva) : -1;
  if (o >= 0) {
    while (o + 20 <= b.length) {
      const ilt = u32(b, o);
      const nameRva = u32(b, o + 12);
      const iat = u32(b, o + 16);
      if (!nameRva || (!ilt && !iat)) break;
      const no = rvaToOff(nameRva);
      let end = no; while (end > 0 && end < b.length && b[end] !== 0) end++;
      const dll = b.toString("ascii", no, end);
      dlls.push(dll);
      const thunkRva = ilt || iat;
      let t = rvaToOff(thunkRva);
      const step = pe32plus ? 8 : 4;
      let guard = 0;
      while (t > 0 && t + step <= b.length && guard++ < 4096) {
        const val = pe32plus ? b.readBigUInt64LE(t) : BigInt(u32(b, t));
        if (val === 0n) break;
        if ((val & (1n << 63n)) === 0n && (val & (1n << 31n)) === 0n) {
          const hn = rvaToOff(Number(val) + 2);
          if (hn > 0) {
            let e2 = hn; while (e2 < b.length && b[e2] !== 0) e2++;
            importedFns.push(b.toString("ascii", hn, e2));
          }
        }
        t += step;
      }
      o += 20;
    }
  }

  const findings = [];
  for (const s of sections) {
    const r = !!(s.chars & 0x40000000), w = !!(s.chars & 0x80000000), x = !!(s.chars & 0x20000000);
    if (r && w && x) findings.push({ kind: "rwx_section", section: s.name, detail: "section is readable+writable+executable" });
    if (s.entropy >= 7.2) findings.push({ kind: "high_entropy_section", section: s.name, detail: `entropy ${s.entropy} bits/byte` });
  }
  const text = sections.find((s) => s.name === ".text");
  // DLLs like ntdll.dll legitimately have AddressOfEntryPoint = 0 (entry unused),
  // so only flag a non-zero entry that lands outside .text.
  if (entry !== 0 && text && (entry < text.vaddr || entry >= text.vaddr + Math.max(text.vsize, text.rawSize))) {
    findings.push({ kind: "entry_outside_text", detail: `entry RVA 0x${entry.toString(16)} not inside .text` });
  }
  if (tlsRva) findings.push({ kind: "tls_callbacks", detail: "TLS callback directory present" });

  const lower = importedFns.map((f) => f.toLowerCase());
  const hits = {};
  for (const [cat, apis] of Object.entries(SENSITIVE_APIS)) {
    const found = apis.filter((a) => lower.includes(a.toLowerCase()));
    if (found.length) {
      hits[cat] = found;
      findings.push({ kind: "sensitive_import", category: cat, apis: found });
    }
  }

  return {
    file: path,
    size: b.length,
    machine: "0x" + machine.toString(16),
    pe32plus,
    imageBase: "0x" + imageBase.toString(16),
    entry: "0x" + entry.toString(16),
    sections: sections.map((s) => ({ name: s.name, vsize: s.vsize, entropy: s.entropy, chars: "0x" + s.chars.toString(16) })),
    sectionCount: sections.length,
    dllCount: dlls.length,
    importedFns: importedFns.length,
    dlls,
    sensitiveImports: hits,
    findings,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const [, , file, ...rest] = process.argv;
  if (!file || file === "--help" || file === "-h") {
    console.log("usage: pe-triage <file> [--json]");
    console.log("static PE heuristics only; exit 0 = parsed, 1 = not a PE");
    process.exit(file ? 0 : 1);
  }
  try {
    const r = triage(file);
    if (rest.includes("--json")) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log(`${r.file}  ${r.size} bytes  machine=${r.machine}  64bit=${r.pe32plus}  sections=${r.sectionCount}  imports=${r.importedFns}`);
      console.log("sections: " + r.sections.map((s) => `${s.name}(h=${s.entropy})`).join(" "));
      for (const f of r.findings) console.log("FINDING " + JSON.stringify(f));
      if (!r.findings.length) console.log("no heuristic findings");
    }
  } catch (e) {
    console.error("ERROR " + e.message);
    process.exit(1);
  }
}
