/*
 * Shared CPython embedding for the hiredis-py fuzz harnesses.
 *
 * The extension's own C sources (src/ and vendor/hiredis) are compiled into the harness with the
 * sanitizer + SanCov flags and registered as the built-in module `hiredis` (PyInit_hiredis), so the
 * harness drives the real Python API (Reader.feed/gets, pack_command) exactly as a Python caller
 * would, while coverage and ASan/UBSan see the extension code.
 *
 * The interpreter uses the plain malloc allocator (not pymalloc), so a use-after-free or overflow of
 * a Python object the extension mis-refcounts is visible to ASan. It is an isolated config (no env
 * vars, no user site, no cwd on sys.path), so nothing outside the input changes a run.
 *
 * State kept across inputs: the interpreter and the imported module (read-only for the harness);
 * every input gets a fresh Reader.
 */
#ifndef HIREDIS_PY_FUZZ_PYEMBED_H
#define HIREDIS_PY_FUZZ_PYEMBED_H

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

PyMODINIT_FUNC PyInit_hiredis(void);

static PyObject *g_mod;            /* the hiredis module */
static PyObject *g_Reader;         /* hiredis.Reader */
static PyObject *g_HiredisError;   /* hiredis.HiredisError (base of ProtocolError) */

static void fuzz_py_init(void) {
    PyPreConfig pre;
    PyPreConfig_InitIsolatedConfig(&pre);
    pre.allocator = PYMEM_ALLOCATOR_MALLOC;
    PyStatus st = Py_PreInitialize(&pre);
    if (PyStatus_Exception(st)) Py_ExitStatusException(st);

    if (PyImport_AppendInittab("hiredis", PyInit_hiredis) < 0) abort();

    PyConfig cfg;
    PyConfig_InitIsolatedConfig(&cfg);
    cfg.site_import = 0;
    cfg.install_signal_handlers = 0;   /* libFuzzer owns the signals */
    st = Py_InitializeFromConfig(&cfg);
    PyConfig_Clear(&cfg);
    if (PyStatus_Exception(st)) Py_ExitStatusException(st);

    g_mod = PyImport_ImportModule("hiredis");
    if (!g_mod) { PyErr_Print(); abort(); }
    g_Reader = PyObject_GetAttrString(g_mod, "Reader");
    g_HiredisError = PyObject_GetAttrString(g_mod, "HiredisError");
    if (!g_Reader || !g_HiredisError) { PyErr_Print(); abort(); }
}

/*
 * Clear an exception the API documents (or that Python itself raises for a bad argument); abort on
 * SystemError, which CPython raises when C code returns NULL without setting an exception or returns
 * a result with one set: that is a bug in the extension (e.g. the gets() error path fixed in 7e77f22).
 */
static void fuzz_py_check_error(void) {
    PyObject *exc = PyErr_Occurred();
    if (!exc) return;
    if (PyErr_GivenExceptionMatches(exc, PyExc_SystemError)) {
        PyErr_Print();
        fprintf(stderr, "hiredis-py fuzz: SystemError from the extension\n");
        abort();
    }
    PyErr_Clear();
}

/* Feed `obj` (bytes/str), then call gets(*args) until it returns False or raises. */
static void fuzz_gets_loop(PyObject *reader, PyObject *gets_args, int max_replies) {
    for (int i = 0; i < max_replies; i++) {
        PyObject *r = PyObject_CallMethod(reader, "gets", gets_args ? "O" : NULL, gets_args);
        if (!r) { fuzz_py_check_error(); return; }
        int done = (r == Py_False);
        if (!done) {
            /* touch the reply the way a client would: repr walks nested lists/dicts/sets */
            PyObject *s = PyObject_Repr(r);
            if (!s) fuzz_py_check_error();
            Py_XDECREF(s);
        }
        Py_DECREF(r);
        if (done) return;
    }
}

#endif
