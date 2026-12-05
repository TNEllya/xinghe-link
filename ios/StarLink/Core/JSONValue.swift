//
//  JSONValue.swift
//  StarLink —— XHL/1 规范化 JSON（签名用）
//
//  必须与 refimpl/xhl.py 的 canon() 逐字节一致：
//      json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
//  规则：键按码位升序、无空白、非 ASCII 原样输出、控制字符 \u00XX。
//  不能直接用 JSONSerialization（键序不保证、斜杠/Unicode 转义策略不同）。
//

import Foundation

public enum JSONValue {
    case s(String)
    case i(Int)
    case b(Bool)
    case a([JSONValue])
    case o([String: JSONValue])

    // MARK: 规范化编码
    public var canonical: Data {
        var out = Data()
        write(self, into: &out)
        return out
    }

    public var plain: Data { canonical }

    private func write(_ v: JSONValue, into out: inout Data) {
        switch v {
        case .s(let s):
            out.append(Data(escape(s).utf8))
        case .i(let n):
            out.append(Data(String(n).utf8))
        case .b(let x):
            out.append(Data((x ? "true" : "false").utf8))
        case .a(let arr):
            out.append(0x5B) // [
            for (i, e) in arr.enumerated() {
                if i > 0 { out.append(0x2C) }
                write(e, into: &out)
            }
            out.append(0x5D)
        case .o(let dict):
            out.append(0x7B) // {
            for (i, k) in dict.keys.sorted().enumerated() {
                if i > 0 { out.append(0x2C) }
                out.append(Data(escape(k).utf8))
                out.append(0x3A) // :
                write(dict[k]!, into: &out)
            }
            out.append(0x7D)
        }
    }

    private func escape(_ s: String) -> String {
        var o = "\""
        for ch in s.unicodeScalars {
            switch ch {
            case "\"":  o += "\\\""
            case "\\":  o += "\\\\"
            case "\n":  o += "\\n"
            case "\r":  o += "\\r"
            case "\t":  o += "\\t"
            case "\u{08}": o += "\\b"
            case "\u{0C}": o += "\\f"
            default:
                if ch.value < 0x20 {
                    o += String(format: "\\u%04x", ch.value)
                } else {
                    o.unicodeScalars.append(ch)
                }
            }
        }
        return o + "\""
    }

    // MARK: 便捷构造 / 取值
    public static func from(_ any: Any) -> JSONValue {
        switch any {
        case let s as String:                return .s(s)
        case let b as Bool:                  return .b(b)           // 必须先于 Int
        case let n as Int:                   return .i(n)
        case let d as Double:                return .i(Int(d))
        case let a as [Any]:                 return .a(a.map(JSONValue.from))
        case let o as [String: Any]:
            var d: [String: JSONValue] = [:]
            for (k, v) in o { d[k] = JSONValue.from(v) }
            return .o(d)
        default:                             return .s("")
        }
    }

    /// 解析（顺序无关时用它；签名一律用 canonical）
    public static func parse(_ data: Data) -> JSONValue? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) else { return nil }
        return JSONValue.from(obj)
    }

    public subscript(key: String) -> JSONValue? {
        if case .o(let d) = self { return d[key] }
        return nil
    }

    public var stringValue: String? { if case .s(let s) = self { return s }; return nil }
    public var intValue: Int?       { if case .i(let i) = self { return i }; return nil }
    public var boolValue: Bool?     { if case .b(let b) = self { return b }; return nil }
    public var arrayValue: [JSONValue]? { if case .a(let a) = self { return a }; return nil }
    public var dictValue: [String: JSONValue]? { if case .o(let o) = self { return o }; return nil }
}
