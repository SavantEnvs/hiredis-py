/*
 * reader_bytes — hiredis.Reader() in its default (bytes) mode over raw reply bytes:
 *
 *     reader = hiredis.Reader()
 *     reader.feed(data)
 *     while (reply := reader.gets()) is not False: repr(reply)
 *     reader.has_data(); reader.len()
 *
 * Reaches every reply callback in src/reader.c (strings, arrays, maps, sets, pushes, integers,
 * doubles, nil, bools, errors; tryParentize) and the RESP2/RESP3 parser in vendor/hiredis/read.c.
 */
#include "pyembed.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    fuzz_py_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    PyObject *buf = PyBytes_FromStringAndSize((const char *)data, (Py_ssize_t)size);
    if (!buf) { fuzz_py_check_error(); return 0; }
    PyObject *reader = PyObject_CallNoArgs(g_Reader);
    if (!reader) { fuzz_py_check_error(); Py_DECREF(buf); return 0; }

    PyObject *r = PyObject_CallMethod(reader, "feed", "O", buf);
    if (!r) {
        fuzz_py_check_error();
    } else {
        Py_DECREF(r);
        fuzz_gets_loop(reader, NULL, 4096);
        r = PyObject_CallMethod(reader, "has_data", NULL);
        if (!r) fuzz_py_check_error();
        Py_XDECREF(r);
        r = PyObject_CallMethod(reader, "len", NULL);
        if (!r) fuzz_py_check_error();
        Py_XDECREF(r);
    }
    Py_DECREF(reader);
    Py_DECREF(buf);
    return 0;
}
