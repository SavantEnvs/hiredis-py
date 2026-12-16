/*
 * fuzz_reader — port of OSS-Fuzz's projects/hiredis-py/fuzz_reader.py (Atheris) to an in-process
 * libFuzzer harness over the same Python API:
 *
 *     reader = hiredis.Reader()
 *     reader.feed(fdp.ConsumeUnicodeNoSurrogates(...))
 *     reader.gets()            # ProtocolError expected
 *
 * The input is decoded as UTF-8 (invalid sequences replaced, so no surrogates, as with
 * ConsumeUnicodeNoSurrogates), fed as a str, and one reply is read.
 */
#include "pyembed.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    fuzz_py_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    PyObject *text = PyUnicode_DecodeUTF8((const char *)data, (Py_ssize_t)size, "replace");
    if (!text) { fuzz_py_check_error(); return 0; }
    PyObject *reader = PyObject_CallNoArgs(g_Reader);
    if (!reader) { fuzz_py_check_error(); Py_DECREF(text); return 0; }

    PyObject *r = PyObject_CallMethod(reader, "feed", "O", text);
    if (!r) {
        fuzz_py_check_error();
    } else {
        Py_DECREF(r);
        fuzz_gets_loop(reader, NULL, 1);
    }
    Py_DECREF(reader);
    Py_DECREF(text);
    return 0;
}
