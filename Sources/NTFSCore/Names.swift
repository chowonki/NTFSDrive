import Foundation

/// How names given by macOS map to the names stored on the volume, and back.
///
/// Normalization: macOS hands a name to the file system in whatever form the caller used (Cocoa
/// paths are decomposed, NFD; most typed names are precomposed, NFC). Windows writes NFC, and
/// NTFS itself compares names only by their $UpCase'd UTF-16 units, so canonically equivalent
/// names would be different names on disk. New names are therefore stored NFC, and a lookup
/// tries the name as given, then its NFC and NFD forms, so a name stored in either form (an NFD
/// name written by another driver included) is found from either form.
///
/// Characters Windows refuses in names (`" * : < > ? \ |`, control characters 0x01-0x1F, and a
/// trailing space or period) are stored as the Services for Macintosh private-use characters,
/// the same table Windows' SFM, macOS smbfs and Samba's `fruit:encoding = private` use:
///
///     0x01-0x1F → U+F001-U+F01F     "  → U+F020    *  → U+F021    :  → U+F022    <  → U+F023
///     >  → U+F024    ?  → U+F025    \  → U+F026    |  → U+F027
///     trailing space → U+F028       trailing period → U+F029
///
/// so Windows can open, rename and delete such files (it shows look-alike glyphs), and listings
/// on the Mac map them back. ('/' never reaches a file system from macOS: Finder's '/' arrives
/// as ':'.) Names stored with the plain characters by older versions stay reachable: a lookup
/// also tries the name unmapped.
///
/// Normalization keeps what NFC would replace by a different character: singletons such as
/// U+212B ANGSTROM SIGN or U+2126 OHM SIGN, the CJK compatibility ideographs (Korean Hanja with
/// several readings, U+F900-U+FAFF, U+2F800-U+2FA1F) and composition exclusions stay as typed,
/// as HFS+ and Windows keep them; only the runs between them are composed. So a name comes back
/// exactly as it was created, and two names Windows tells apart stay apart.
///
/// NTFS names are any 16-bit units, so Windows can store a surrogate without its pair. Such a
/// unit can't be part of a String; it is shown as a private-use character, U+E800 + (unit -
/// U+D800) (U+E800-U+EFFF), and a lookup maps that back, so each such name stays distinct and
/// can be opened, renamed and deleted.
public enum NTFSNames {
    private static let toPrivate: [UInt16: UInt16] = {
        var m: [UInt16: UInt16] = [:]
        for c in UInt16(0x01)...0x1F { m[c] = 0xF000 + c }
        let table: [(Character, UInt16)] = [("\"", 0xF020), ("*", 0xF021), (":", 0xF022), ("<", 0xF023),
                                            (">", 0xF024), ("?", 0xF025), ("\\", 0xF026), ("|", 0xF027)]
        for (c, p) in table { m[c.utf16.first!] = p }
        return m
    }()
    private static let fromPrivate: [UInt16: UInt16] = Dictionary(uniqueKeysWithValues: toPrivate.map { ($1, $0) })
    private static let trailingSpace: UInt16 = 0xF028, trailingPeriod: UInt16 = 0xF029

    /// Maps characters Windows refuses to their private-use stand-ins.
    static func encode(_ units: [UInt16]) -> [UInt16] {
        var out = units.map { toPrivate[$0] ?? $0 }
        if let last = out.last {
            if last == 0x20 { out[out.count - 1] = trailingSpace }
            else if last == 0x2E { out[out.count - 1] = trailingPeriod }
        }
        return out
    }

    /// The exact inverse of `encode` (U+F028/U+F029 only in the last position, where `encode`
    /// puts them), so every listed name looks up the same entry again.
    static func decode(_ units: [UInt16]) -> [UInt16] {
        var out = units.map { fromPrivate[$0] ?? $0 }
        if let last = out.last {
            if last == trailingSpace { out[out.count - 1] = 0x20 }
            else if last == trailingPeriod { out[out.count - 1] = 0x2E }
        }
        return out
    }

    /// Whether NFC would turn the scalar on its own into something else (a singleton, a CJK
    /// compatibility ideograph, a composition exclusion): such scalars are kept as they are.
    private static func keptAsIs(_ c: Unicode.Scalar) -> Bool {
        let v = c.value
        if v < 0x300 { return false }   // nothing below U+0300 changes on its own
        if (0xF900...0xFAFF).contains(v) || (0x2F800...0x2FA1F).contains(v) { return true }
        let one = String(Character(c))
        return one.precomposedStringWithCanonicalMapping.unicodeScalars.elementsEqual(one.unicodeScalars) == false
    }

    /// `name` composed (NFC) or decomposed (NFD), except for the scalars `keptAsIs` leaves alone.
    static func normalized(_ name: String, decompose: Bool) -> String {
        var out = String.UnicodeScalarView()
        var run = String.UnicodeScalarView()
        func flush() {
            guard !run.isEmpty else { return }
            let r = String(run)
            out.append(contentsOf: (decompose ? r.decomposedStringWithCanonicalMapping : r.precomposedStringWithCanonicalMapping).unicodeScalars)
            run = String.UnicodeScalarView()
        }
        for c in name.unicodeScalars {
            if keptAsIs(c) { flush(); out.append(c) } else { run.append(c) }
        }
        flush()
        return String(out)
    }

    /// The form new names take: NFC without changing singletons and compatibility ideographs.
    /// The FSKit extension hands names to the engine in this form, so what it reports back is
    /// what was stored.
    public static func normalized(_ name: String) -> String { normalized(name, decompose: false) }

    /// The UTF-16 units a new name is stored as: normalized (see above), then Windows-safe.
    public static func storedUnits(_ name: String) -> [UInt16] {
        encode(Array(normalized(name).utf16))
    }

    /// First private-use unit standing for a lone surrogate (U+D800 → U+E800 … U+DFFF → U+EFFF).
    private static let surrogateStandIn: UInt16 = 0xE800

    /// Replaces surrogates without their pair by private-use stand-ins (a String can't hold them).
    static func escapeLoneSurrogates(_ units: [UInt16]) -> [UInt16] {
        var out = units
        var i = 0
        while i < out.count {
            let u = out[i]
            if UTF16.isLeadSurrogate(u), i + 1 < out.count, UTF16.isTrailSurrogate(out[i + 1]) { i += 2; continue }
            if (0xD800...0xDFFF).contains(u) { out[i] = surrogateStandIn + (u - 0xD800) }
            i += 1
        }
        return out
    }

    /// The inverse of `escapeLoneSurrogates` (every stand-in back to its surrogate).
    static func unescapeLoneSurrogates(_ units: [UInt16]) -> [UInt16] {
        units.map { (surrogateStandIn...surrogateStandIn + 0x7FF).contains($0) ? $0 - surrogateStandIn + 0xD800 : $0 }
    }

    /// The name macOS sees for stored units.
    public static func displayName(_ units: [UInt16]) -> String {
        String(decoding: escapeLoneSurrogates(decode(units)), as: UTF16.self)
    }

    /// The stored forms a name may have, most likely first, without duplicates (compared by
    /// UTF-16 units: Swift's String equality treats NFC and NFD as equal): as given, as new
    /// names are stored, decomposed, each with and without the Windows-safe stand-ins, then
    /// with stand-ins for lone surrogates mapped back.
    static func candidates(_ name: String) -> [[UInt16]] {
        let forms = [Array(name.utf16), Array(normalized(name, decompose: false).utf16),
                     Array(normalized(name, decompose: true).utf16)]
        var out: [[UInt16]] = []
        for u in forms.map(encode) + forms where !out.contains(u) { out.append(u) }
        for u in out where u.contains(where: { (0xE800...0xEFFF).contains($0) }) {
            let raw = unescapeLoneSurrogates(u)
            if !out.contains(raw) { out.append(raw) }
        }
        return out
    }

    /// Whether Windows treats the name as a device (CON, PRN, AUX, NUL, COM1-9, LPT1-9, also
    /// with an extension such as "con.txt", and with spaces before the extension). Win32 opens
    /// the device instead of such a file, so Explorer and ordinary programs can't open, rename
    /// or delete it; only "\\?\" paths reach it.
    static func isWindowsDeviceName(_ units: [UInt16]) -> Bool {
        var base = Array(units.prefix { $0 != 0x2E })
        while base.last == 0x20 { base.removeLast() }
        guard base.count == 3 || base.count == 4 else { return false }
        let upper = base.map { $0 >= 0x61 && $0 <= 0x7A ? $0 - 0x20 : $0 }
        let s = String(decoding: upper, as: UTF16.self)
        if ["CON", "PRN", "AUX", "NUL"].contains(s) { return true }
        guard upper.count == 4, s.hasPrefix("COM") || s.hasPrefix("LPT") else { return false }
        // COM1-9, LPT1-9 and the superscript digits ¹ ² ³ that Windows also matches.
        return (0x31...0x39).contains(upper[3]) || [0xB9, 0xB2, 0xB3].contains(upper[3])
    }
}
