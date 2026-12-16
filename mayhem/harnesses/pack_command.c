/*
 * pack_command — hiredis.pack_command(tuple) over fuzzer-built argument tuples, checked by feeding
 * the packed command back into hiredis.Reader:
 *
 *     packed = hiredis.pack_command(tuple(args))
 *     assert Reader().feed(packed) and Reader.gets() == [expected bytes of each arg]
 *
 * Input: a sequence of records `type, len, payload[len]`, type % 8:
 *   0 bytes, 1 str (payload as UTF-8, invalid sequences replaced), 2 memoryview of bytes,
 *   3 sliced memoryview (start and step from the payload; may be non-contiguous or reversed),
 *   4 int (from up to 8 payload bytes), 5 float (8 bytes), 6 big int (int.from_bytes of the payload),
 *   7 None (pack_command raises TypeError).
 * The round-trip check runs when every argument has a defined encoding (bytes, str as UTF-8,
 * contiguous memoryview, repr() of int/float, as src/pack.c documents): a mismatch aborts.
 */
#include "pyembed.h"

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    fuzz_py_init();
    return 0;
}

static PyObject *sliced_view(const char *p, size_t len) {
    Py_ssize_t step = 1, start = 0;
    if (len > 0) {
        step = (int8_t)p[0] % 4;
        if (step == 0) step = 1;
        start = len > 1 ? (uint8_t)p[1] % len : 0;
    }
    PyObject *b = PyBytes_FromStringAndSize(p, len);
    PyObject *mv = b ? PyMemoryView_FromObject(b) : NULL;
    PyObject *sl = mv ? Py_BuildValue("(nOn)", start, Py_None, step) : NULL;
    PyObject *slice = sl ? PySlice_New(PyTuple_GET_ITEM(sl, 0), Py_None, PyTuple_GET_ITEM(sl, 2)) : NULL;
    PyObject *arg = slice ? PyObject_GetItem(mv, slice) : NULL;
    Py_XDECREF(slice);
    Py_XDECREF(sl);
    Py_XDECREF(mv);
    Py_XDECREF(b);
    return arg;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    PyObject *args = PyList_New(0), *expected = PyList_New(0);
    if (!args || !expected) abort();
    int checkable = 1;
    size_t i = 0;
    while (i + 2 <= size && PyList_GET_SIZE(args) < 64) {
        uint8_t type = data[i] % 8;
        size_t len = data[i + 1];
        i += 2;
        if (len > size - i) len = size - i;
        const char *p = (const char *)data + i;
        i += len;
        PyObject *arg = NULL, *exp = NULL;
        switch (type) {
        case 0:
            arg = PyBytes_FromStringAndSize(p, len);
            exp = Py_XNewRef(arg);
            break;
        case 1:
            arg = PyUnicode_DecodeUTF8(p, len, "replace");
            exp = arg ? PyUnicode_AsUTF8String(arg) : NULL;
            break;
        case 2: {
            PyObject *b = PyBytes_FromStringAndSize(p, len);
            arg = b ? PyMemoryView_FromObject(b) : NULL;
            exp = b;
            break;
        }
        case 3:
            arg = sliced_view(p, len);
            checkable = 0; /* pack_command defines the encoding only for contiguous buffers */
            break;
        case 4: {
            int64_t v = 0;
            memcpy(&v, p, len < 8 ? len : 8);
            arg = PyLong_FromLongLong(v);
            break;
        }
        case 5: {
            double d = 0;
            memcpy(&d, p, len < 8 ? len : 8);
            arg = PyFloat_FromDouble(d);
            break;
        }
        case 6:
            arg = PyObject_CallMethod((PyObject *)&PyLong_Type, "from_bytes", "y#s",
                                      p, (Py_ssize_t)len, "little");
            break;
        default:
            arg = Py_NewRef(Py_None);
            checkable = 0;
            break;
        }
        if (!arg) { fuzz_py_check_error(); Py_XDECREF(exp); checkable = 0; continue; }
        if (type >= 4 && type <= 6) {
            PyObject *rep = PyObject_Repr(arg);
            exp = rep ? PyUnicode_AsUTF8String(rep) : NULL;
            Py_XDECREF(rep);
        }
        PyList_Append(args, arg);
        if (exp) PyList_Append(expected, exp);
        else if (type != 3 && type != 7) checkable = 0;
        Py_DECREF(arg);
        Py_XDECREF(exp);
        fuzz_py_check_error();
    }

    PyObject *tuple = PyList_AsTuple(args);
    PyObject *packed = tuple ? PyObject_CallMethod(g_mod, "pack_command", "O", tuple) : NULL;
    if (!packed) {
        fuzz_py_check_error();
    } else if (checkable && PyList_GET_SIZE(args) > 0) {
        PyObject *reader = PyObject_CallNoArgs(g_Reader);
        PyObject *r = reader ? PyObject_CallMethod(reader, "feed", "O", packed) : NULL;
        Py_XDECREF(r);
        PyObject *reply = r ? PyObject_CallMethod(reader, "gets", NULL) : NULL;
        int eq = reply ? PyObject_RichCompareBool(reply, expected, Py_EQ) : -1;
        if (eq != 1) {
            if (PyErr_Occurred()) PyErr_Print();
            PyObject *rp = reply ? PyObject_Repr(reply) : NULL, *ep = PyObject_Repr(expected);
            fprintf(stderr, "pack_command round-trip mismatch: got %s expected %s\n",
                    rp ? PyUnicode_AsUTF8(rp) : "(error)", ep ? PyUnicode_AsUTF8(ep) : "?");
            abort();
        }
        Py_XDECREF(reply);
        Py_XDECREF(reader);
    }
    Py_XDECREF(packed);
    Py_XDECREF(tuple);
    Py_DECREF(expected);
    Py_DECREF(args);
    return 0;
}
