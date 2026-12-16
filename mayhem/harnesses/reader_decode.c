/*
 * reader_decode — hiredis.Reader with decoding options and incremental (chunked) feeds:
 *
 *     reader = hiredis.Reader(encoding=E, errors=X[, notEnoughData=sentinel])
 *     reader.setmaxbuf(M)
 *     for each chunk:  reader.feed(buf, off, n); drain reader.gets(shouldDecode)
 *     (optionally reader.set_encoding(...) between chunks)
 *
 * Input layout: 4 config bytes, then the RESP stream.
 *   b0: bits 0-2 encoding, bits 3-4 errors, bit 5 notEnoughData sentinel, bit 6 set_encoding midway,
 *       bit 7 shouldDecode for gets()
 *   b1: maxbuf selector   b2: chunk size (1..255, 0 = whole buffer)   b3: set_encoding choice
 * Reaches createDecodedString (PyUnicode_Decode and its stashed-error path), Reader_feed's offset /
 * length checks, the gets() error restore, setmaxbuf and read.c's state across partial feeds.
 *
 * Reader keeps the `encoding`/`errors` char* it is given, borrowed from the str argument
 * (_Reader_set_encoding; see the comment in Reader_dealloc), so a str that dies before the Reader is
 * a use-after-free in createDecodedString. The harness keeps one str object per name alive for the
 * whole run, as string literals in a Python program are, so every input is not that same crash.
 */
#include "pyembed.h"

static const char *const ENCODINGS[8] = {
    "utf-8", "ascii", "latin-1", "utf-16", "utf-32", "cp1252", "utf-8-sig", "idna"};
static const char *const ERRORS[4] = {"strict", "replace", "ignore", "backslashreplace"};
static const long MAXBUF[4] = {0, 16, 1024, 1024 * 1024};
static PyObject *g_enc[8], *g_err[4];   /* immortal for the run (see above) */

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    fuzz_py_init();
    for (int i = 0; i < 8; i++) g_enc[i] = PyUnicode_InternFromString(ENCODINGS[i]);
    for (int i = 0; i < 4; i++) g_err[i] = PyUnicode_InternFromString(ERRORS[i]);
    return 0;
}

static void drain(PyObject *reader, PyObject *decode, PyObject *sentinel) {
    for (int i = 0; i < 4096; i++) {
        PyObject *r = PyObject_CallMethod(reader, "gets", "O", decode);
        if (!r) { fuzz_py_check_error(); return; }
        int done = r == Py_False || (sentinel && r == sentinel);
        if (!done) {
            PyObject *s = PyObject_Repr(r);
            if (!s) fuzz_py_check_error();
            Py_XDECREF(s);
        }
        Py_DECREF(r);
        if (done) return;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return -1;
    uint8_t b0 = data[0], b1 = data[1], b2 = data[2], b3 = data[3];
    data += 4; size -= 4;

    PyObject *sentinel = (b0 & 0x20) ? PyObject_CallNoArgs((PyObject *)&PyBaseObject_Type) : NULL;
    PyObject *kwargs = Py_BuildValue("{s:O,s:O}", "encoding", g_enc[b0 & 7],
                                     "errors", g_err[(b0 >> 3) & 3]);
    if (!kwargs) { fuzz_py_check_error(); Py_XDECREF(sentinel); return 0; }
    if (sentinel) PyDict_SetItemString(kwargs, "notEnoughData", sentinel);
    PyObject *empty = PyTuple_New(0);
    PyObject *reader = PyObject_Call(g_Reader, empty, kwargs);
    Py_DECREF(empty);
    Py_DECREF(kwargs);
    if (!reader) { fuzz_py_check_error(); Py_XDECREF(sentinel); return 0; }

    PyObject *r = PyObject_CallMethod(reader, "setmaxbuf", "l", MAXBUF[b1 & 3]);
    if (!r) fuzz_py_check_error();
    Py_XDECREF(r);

    PyObject *buf = PyBytes_FromStringAndSize((const char *)data, (Py_ssize_t)size);
    PyObject *decode = (b0 & 0x80) ? Py_True : Py_False;
    size_t chunk = b2 ? b2 : (size ? size : 1);
    int switched = 0;
    for (size_t off = 0; buf && off <= size; off += chunk) {
        size_t n = size - off < chunk ? size - off : chunk;
        r = PyObject_CallMethod(reader, "feed", "Onn", buf, (Py_ssize_t)off, (Py_ssize_t)n);
        if (!r) { fuzz_py_check_error(); break; }
        Py_DECREF(r);
        drain(reader, decode, sentinel);
        if ((b0 & 0x40) && !switched && off * 2 >= size) {
            switched = 1;
            r = PyObject_CallMethod(reader, "set_encoding", "OO", g_enc[b3 & 7],
                                    g_err[(b3 >> 3) & 3]);
            if (!r) fuzz_py_check_error();
            Py_XDECREF(r);
        }
        if (n < chunk) break;
    }
    if (!buf) fuzz_py_check_error();
    r = PyObject_CallMethod(reader, "getmaxbuf", NULL);
    if (!r) fuzz_py_check_error();
    Py_XDECREF(r);

    Py_XDECREF(buf);
    Py_DECREF(reader);
    Py_XDECREF(sentinel);
    return 0;
}
