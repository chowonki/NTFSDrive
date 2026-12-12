import Foundation

extension NTFSVolume {
    /// A read-only description of MFT slot `n` straight from the disk (no cache, no
    /// initialized-size rule): for diagnosing what a check reports. Never writes.
    public func recordReport(_ n: UInt64) -> String {
        var out: [String] = []
        let rs = UInt64(recordSize)
        out.append("slot \(n): $MFT data \(mftData.dataSize / rs) records, initialized \(mftData.initializedSize / rs) records" +
                   (n >= mftData.initializedSize / rs ? "  (PAST initialized)" : ""))
        if let bm = try? file(MFTRef.mft).attribute(.bitmap), n >> 3 < bm.size,
           let byte = try? read(bm, offset: n >> 3, count: 1).first {
            out.append("  bitmap bit: \(byte & (1 << UInt8(n & 7)) != 0)")
        } else { out.append("  bitmap bit: unreadable") }
        guard n < mftData.dataSize / rs, var b = try? readNonResident(mftData, offset: n * rs, count: recordSize) else {
            out.append("  slot unreadable"); return out.joined(separator: "\n")
        }
        let sig = String(decoding: b[0..<4], as: UTF8.self)
        if b.allSatisfy({ $0 == 0 }) { out.append("  all zero"); return out.joined(separator: "\n") }
        out.append("  signature: \(sig)")
        guard sig == "FILE" else { return out.joined(separator: "\n") }
        let fixed = (try? Fixup.apply(&b)) != nil
        let r = MFTRecord(number: n, bytes: b)
        out.append("  fixup ok: \(fixed)  flags: 0x\(String(r.flags, radix: 16)) (inUse \(r.inUse), dir \(r.isDirectory))  self#: \(b.u32(0x2C))  seq: \(r.sequence)  linkCount: \(r.linkCount)  base: \(r.baseRecord)  LSN: \(b.u64(0x08))")
        if let attrs = try? r.attributes() {
            for a in attrs {
                var line = "  attr 0x\(String(a.type, radix: 16))"
                if a.type == 0x30, let fn = FileNameAttr(a.value) {
                    line += " name \"\(fn.nameString)\" ns \(fn.namespace) parent \(fn.parent & 0xFFFF_FFFF_FFFF)/seq \(fn.parent >> 48) size \(fn.dataSize)"
                }
                out.append(line)
            }
        } else { out.append("  attributes unreadable") }
        return out.joined(separator: "\n")
    }
}
