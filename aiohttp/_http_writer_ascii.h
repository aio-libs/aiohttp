#ifndef AIOHTTP_HTTP_WRITER_ASCII_H
#define AIOHTTP_HTTP_WRITER_ASCII_H

#include <Python.h>
#include <stdint.h>

#if !defined(AIOHTTP_HW_PORTABLE_FALLBACK)
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define AIOHTTP_HW_USE_NEON 1
#elif defined(__SSE2__) || defined(_M_X64) || defined(_M_AMD64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define AIOHTTP_HW_USE_SSE2 1
#endif
#endif

/* Validate a PyUnicode_IS_ASCII buffer (all bytes in 0x00..0x7F).
 * Returns 1 if any byte c satisfies (c < 0x20 && c != 0x09) || c == 0x7F, else 0.
 * https://www.rfc-editor.org/info/rfc9110/#section-5.5-5
 * https://www.rfc-editor.org/info/rfc9112/#section-4-3
 */
static inline int
_aiohttp_has_forbidden_ascii_ctrl(const unsigned char *data, Py_ssize_t len)
{
    Py_ssize_t i = 0;

#if defined(AIOHTTP_HW_USE_NEON)
    if (len >= 16) {
        const uint8x16_t v20 = vdupq_n_u8(0x20);
        const uint8x16_t v09 = vdupq_n_u8(0x09);
        const uint8x16_t v7f = vdupq_n_u8(0x7F);
        for (; i + 16 <= len; i += 16) {
            uint8x16_t v = vld1q_u8(data + i);
            uint8x16_t lt20 = vcltq_u8(v, v20);
            uint8x16_t eq09 = vceqq_u8(v, v09);
            uint8x16_t bad = vorrq_u8(vbicq_u8(lt20, eq09), vceqq_u8(v, v7f));
            if (vmaxvq_u8(bad) != 0) {
                return 1;
            }
        }
    }
#elif defined(AIOHTTP_HW_USE_SSE2)
    if (len >= 16) {
        const __m128i v20 = _mm_set1_epi8(0x20);
        const __m128i v09 = _mm_set1_epi8(0x09);
        const __m128i v7f = _mm_set1_epi8(0x7F);
        for (; i + 16 <= len; i += 16) {
            __m128i v = _mm_loadu_si128((const __m128i *)(data + i));
            /* Input is ASCII (0x00..0x7F), so signed int8 comparison < 0x20 is exact. */
            __m128i lt20 = _mm_cmplt_epi8(v, v20);
            __m128i eq09 = _mm_cmpeq_epi8(v, v09);
            __m128i bad = _mm_or_si128(_mm_andnot_si128(eq09, lt20), _mm_cmpeq_epi8(v, v7f));
            if (_mm_movemask_epi8(bad) != 0) {
                return 1;
            }
        }
    }
#endif

    for (; i < len; i++) {
        unsigned char c = data[i];
        if ((c < 0x20 && c != 0x09) || c == 0x7F) {
            return 1;
        }
    }
    return 0;
}

#endif /* AIOHTTP_HTTP_WRITER_ASCII_H */
