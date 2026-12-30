// parse_asm.cpp - hot-path numeric parsers implemented in x86-64 assembly.
// Correctness: strictly match Python int(s, 16) / int(s) for well-formed tokens
// (which is what /proc and ELF/PE parsing feed in). Return false on any
// non-conforming char so callers can fall back.
//
// The asm functions take a pointer and length and return the parsed value in
// RAX; a second return register (RDX) carries 0 = ok / 1 = invalid char.
#include "ll.hpp"

namespace ll {

// Parse n hex chars (no 0x prefix). RAX = value, RDX = 0 ok / 1 bad char.
static inline uint64_t asm_parse_hex(const char* s, size_t n, uint64_t* ok_flag) {
    uint64_t val;
    uint64_t flag;
    __asm__ volatile(
        "xor %%rax, %%rax\n\t"          // acc = 0
        "xor %%r8, %%r8\n\t"            // i = 0
        "1:\n\t"
        "cmp %[n], %%r8\n\t"
        "jae 3f\n\t"                    // done
        "movzbl (%[s],%%r8,1), %%ecx\n\t"
        "sub $'0', %%ecx\n\t"
        "cmp $9, %%ecx\n\t"
        "jbe 2f\n\t"                    // 0-9 ok
        "movzbl (%[s],%%r8,1), %%ecx\n\t"
        "or $0x20, %%ecx\n\t"           // tolower
        "sub $'a', %%ecx\n\t"
        "cmp $5, %%ecx\n\t"
        "ja 4f\n\t"                     // not a-f -> bad
        "add $10, %%ecx\n\t"
        "2:\n\t"
        "shl $4, %%rax\n\t"
        "add %%rcx, %%rax\n\t"          // acc = acc*16 + digit
        "inc %%r8\n\t"
        "jmp 1b\n\t"
        "4:\n\t"
        "mov $1, %%rdx\n\t"             // bad char
        "jmp 5f\n\t"
        "3:\n\t"
        "xor %%rdx, %%rdx\n\t"          // ok
        "5:\n\t"
        : [val] "=&a"(val), [flag] "=&d"(flag)
        : [s] "r"(s), [n] "r"(n)
        : "rcx", "r8", "cc", "memory");
    *ok_flag = flag;
    return val;
}

bool parse_hex(const char* s, size_t n, uint64_t& out) {
    if (n == 0) return false;
    uint64_t ok = 0;
    uint64_t v = asm_parse_hex(s, n, &ok);
    if (ok) return false;
    out = v;
    return true;
}

// Parse n decimal digits. RAX = value, RDX = 0 ok / 1 bad char.
static inline uint64_t asm_parse_dec(const char* s, size_t n, uint64_t* ok_flag) {
    uint64_t val;
    uint64_t flag;
    __asm__ volatile(
        "xor %%rax, %%rax\n\t"
        "xor %%r8, %%r8\n\t"
        "1:\n\t"
        "cmp %[n], %%r8\n\t"
        "jae 3f\n\t"
        "movzbl (%[s],%%r8,1), %%ecx\n\t"
        "sub $'0', %%ecx\n\t"
        "cmp $9, %%ecx\n\t"
        "ja 4f\n\t"
        "imul $10, %%rax, %%rax\n\t"
        "add %%rcx, %%rax\n\t"
        "inc %%r8\n\t"
        "jmp 1b\n\t"
        "4:\n\t"
        "mov $1, %%rdx\n\t"
        "jmp 5f\n\t"
        "3:\n\t"
        "xor %%rdx, %%rdx\n\t"
        "5:\n\t"
        : [val] "=&a"(val), [flag] "=&d"(flag)
        : [s] "r"(s), [n] "r"(n)
        : "rcx", "r8", "cc", "memory");
    *ok_flag = flag;
    return val;
}

bool parse_u64_dec(const char* s, size_t n, uint64_t& out) {
    if (n == 0) return false;
    uint64_t ok = 0;
    uint64_t v = asm_parse_dec(s, n, &ok);
    if (ok) return false;
    out = v;
    return true;
}

// Signed decimal (leading '-' allowed). Returns Python-like int().
int64_t parse_i64_dec(const char* s, size_t n) {
    bool neg = false;
    size_t i = 0;
    if (n > 0 && s[0] == '-') { neg = true; i = 1; }
    else if (n > 0 && s[0] == '+') { i = 1; }
    uint64_t ok = 0;
    uint64_t v = asm_parse_dec(s + i, n - i, &ok);
    if (ok) return 0;  // caller treats 0 as "parse failed" (matches int try/except)
    return neg ? -(int64_t)v : (int64_t)v;
}

// "0x..." lowercase hex like Python hex().
std::string hex_lower(uint64_t v) {
    static const char* digits = "0123456789abcdef";
    char buf[32];
    int i = 0;
    if (v == 0) {
        buf[i++] = '0';
    } else {
        while (v) {
            buf[i++] = digits[v & 0xF];
            v >>= 4;
        }
    }
    std::string out = "0x";
    while (i > 0) out.push_back(buf[--i]);
    return out;
}

}  // namespace ll

