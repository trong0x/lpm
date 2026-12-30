// output.cpp - JSON (Python json.dump(indent=2)-compatible) + table emitter.
// Accuracy: the C++ JSON must be byte-identical to the Python reference for the
// same data. Python's json.dump(indent=2) emits:
//   - keys in insertion order (we build rows in exactly that order)
//   - separator ": " between key and value
//   - ",\n" + indent between items
//   - indentation 2 spaces per level
//   - null, true, false literals
//   - ensure_ascii=True by default => non-ASCII escaped as \uXXXX
//   - no trailing newline in dump(); the caller writes "\n" after.
// We capture field order in a Row type so emission matches insertion order.
#include "ll.hpp"

#include <cstdio>

namespace ll {

// Escapes like Python json.dumps(ensure_ascii=True): control chars as short
// escapes (\n \t \r \b \f), quote, backslash, non-ASCII as \uXXXX.
std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    size_t i = 0, n = s.size();
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"': out += "\\\""; ++i; continue;
            case '\\': out += "\\\\"; ++i; continue;
            case '\n': out += "\\n"; ++i; continue;
            case '\r': out += "\\r"; ++i; continue;
            case '\t': out += "\\t"; ++i; continue;
            case '\b': out += "\\b"; ++i; continue;
            case '\f': out += "\\f"; ++i; continue;
            default: break;
        }
        if (c < 0x20) {
            char b[8];
            std::snprintf(b, sizeof(b), "\\u%04x", c);
            out += b;
            ++i;
        } else if (c < 0x80) {
            out += (char)c;
            ++i;
        } else {
            // Decode one UTF-8 sequence, mirror json.dumps(ensure_ascii=True).
            uint32_t cp = 0;
            int extra = 0;
            if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
            else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
            else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
            ++i;
            for (int k = 0; k < extra && i < n; ++k, ++i)
                cp = (cp << 6) | ((unsigned char)s[i] & 0x3F);
            if (cp <= 0xFFFF) {
                char b[16];
                std::snprintf(b, sizeof(b), "\\u%04x", cp);
                out += b;
            } else {
                cp -= 0x10000;
                char b[24];
                std::snprintf(b, sizeof(b), "\\u%04x\\u%04x",
                              0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
                out += b;
            }
        }
    }
    return out;
}

}  // namespace ll
