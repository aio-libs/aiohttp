from cpython.bytes cimport PyBytes_FromStringAndSize
from cpython.exc cimport PyErr_NoMemory
from cpython.mem cimport PyMem_Free, PyMem_Malloc, PyMem_Realloc
from libc.stdint cimport uint8_t, uint64_t
from libc.string cimport memcpy

from multidict import istr


cdef extern from "Python.h":
    Py_ssize_t PY_SSIZE_T_MAX
    int PyUnicode_IS_ASCII(object o)
    Py_ssize_t PyUnicode_GET_LENGTH(object o)
    const unsigned char *PyUnicode_1BYTE_DATA(object o)

cdef extern from "_http_writer_ascii.h":
    int _aiohttp_has_forbidden_ascii_ctrl(const unsigned char *data, Py_ssize_t len)

DEF BUF_SIZE = 16 * 1024  # 16KiB

cdef object _istr = istr


# ----------------- writer ---------------------------

cdef struct Writer:
    char *buf
    Py_ssize_t size
    Py_ssize_t pos
    bint heap_allocated


cdef inline void _init_writer(Writer* writer, char *buf):
    writer.buf = buf
    writer.size = BUF_SIZE
    writer.pos = 0
    writer.heap_allocated = 0


cdef inline void _release_writer(Writer* writer):
    if writer.heap_allocated:
        PyMem_Free(writer.buf)


cdef inline int _ensure_capacity(Writer* writer, Py_ssize_t extra):
    cdef char *buf
    cdef Py_ssize_t needed
    cdef Py_ssize_t new_size

    if extra > PY_SSIZE_T_MAX - writer.pos:
        PyErr_NoMemory()
        return -1
    needed = writer.pos + extra
    if needed <= writer.size:
        return 0

    if writer.size <= PY_SSIZE_T_MAX // 2:
        new_size = writer.size * 2
    else:
        new_size = needed
    if new_size < needed:
        if needed <= PY_SSIZE_T_MAX - BUF_SIZE:
            new_size = needed + BUF_SIZE
        else:
            new_size = needed

    if not writer.heap_allocated:
        buf = <char*>PyMem_Malloc(new_size)
        if buf == NULL:
            PyErr_NoMemory()
            return -1
        memcpy(buf, writer.buf, writer.pos)
    else:
        buf = <char*>PyMem_Realloc(writer.buf, new_size)
        if buf == NULL:
            PyErr_NoMemory()
            return -1
    writer.buf = buf
    writer.size = new_size
    writer.heap_allocated = 1
    return 0


cdef inline int _write_byte(Writer* writer, uint8_t ch):
    if writer.pos == writer.size:
        if _ensure_capacity(writer, 1) < 0:
            return -1
    writer.buf[writer.pos] = <char>ch
    writer.pos += 1
    return 0


cdef inline int _write_utf8(Writer* writer, Py_UCS4 symbol):
    cdef uint64_t utf = <uint64_t> symbol

    if utf < 0x80:
        return _write_byte(writer, <uint8_t>utf)
    elif utf < 0x800:
        if _write_byte(writer, <uint8_t>(0xc0 | (utf >> 6))) < 0:
            return -1
        return _write_byte(writer, <uint8_t>(0x80 | (utf & 0x3f)))
    elif 0xD800 <= utf <= 0xDFFF:
        # surrogate pair, ignored
        return 0
    elif utf < 0x10000:
        if _write_byte(writer, <uint8_t>(0xe0 | (utf >> 12))) < 0:
            return -1
        if _write_byte(writer, <uint8_t>(0x80 | ((utf >> 6) & 0x3f))) < 0:
            return -1
        return _write_byte(writer, <uint8_t>(0x80 | (utf & 0x3f)))
    elif utf > 0x10FFFF:
        # symbol is too large
        return 0
    else:
        if _write_byte(writer, <uint8_t>(0xf0 | (utf >> 18))) < 0:
            return -1
        if _write_byte(writer, <uint8_t>(0x80 | ((utf >> 12) & 0x3f))) < 0:
            return -1
        if _write_byte(writer, <uint8_t>(0x80 | ((utf >> 6) & 0x3f))) < 0:
            return -1
        return _write_byte(writer, <uint8_t>(0x80 | (utf & 0x3f)))


cdef inline int _write_str_and_2bytes_raise_on_nlcr(
    Writer* writer, object s, uint8_t b1, uint8_t b2
):
    cdef Py_UCS4 ch
    cdef str out_str
    cdef Py_ssize_t slen
    cdef const unsigned char *data

    if type(s) is str or type(s) is _istr:
        out_str = <str>s
    elif not isinstance(s, str):
        raise TypeError("Cannot serialize non-str key {!r}".format(s))
    else:
        out_str = str(s)

    if PyUnicode_IS_ASCII(out_str):
        slen = PyUnicode_GET_LENGTH(out_str)
        data = PyUnicode_1BYTE_DATA(out_str)
        if _aiohttp_has_forbidden_ascii_ctrl(data, slen):
            raise ValueError(
                "Forbidden control character detected in headers. "
                "Potential header injection attack."
            )
        if _ensure_capacity(writer, slen + 2) < 0:
            return -1
        if slen > 0:
            memcpy(writer.buf + writer.pos, data, slen)
            writer.pos += slen
        writer.buf[writer.pos] = <char>b1
        writer.buf[writer.pos + 1] = <char>b2
        writer.pos += 2
        return 0

    for ch in out_str:
        # https://www.rfc-editor.org/info/rfc9110/#section-5.5-5
        # https://www.rfc-editor.org/info/rfc9112/#section-4-3
        if (ch < 0x20 and ch != 0x09) or ch == 0x7F:
            raise ValueError(
                "Forbidden control character detected in headers. "
                "Potential header injection attack."
            )
        if _write_utf8(writer, ch) < 0:
            return -1
    if _ensure_capacity(writer, 2) < 0:
        return -1
    writer.buf[writer.pos] = <char>b1
    writer.buf[writer.pos + 1] = <char>b2
    writer.pos += 2
    return 0


# --------------- _serialize_headers ----------------------

def _serialize_headers(str status_line, headers):
    cdef Writer writer
    cdef object key
    cdef object val
    cdef char buf[BUF_SIZE]

    _init_writer(&writer, buf)

    try:
        if _write_str_and_2bytes_raise_on_nlcr(&writer, status_line, b'\r', b'\n') < 0:
            raise

        for key, val in headers.items():
            if _write_str_and_2bytes_raise_on_nlcr(&writer, key, b':', b' ') < 0:
                raise
            if _write_str_and_2bytes_raise_on_nlcr(&writer, val, b'\r', b'\n') < 0:
                raise

        if _ensure_capacity(&writer, 2) < 0:
            raise
        writer.buf[writer.pos] = b'\r'
        writer.buf[writer.pos + 1] = b'\n'
        writer.pos += 2

        return PyBytes_FromStringAndSize(writer.buf, writer.pos)
    finally:
        _release_writer(&writer)
