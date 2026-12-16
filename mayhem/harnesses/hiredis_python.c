/*
 * hiredis-python — the system CPython interpreter with the hiredis extension (src/ and
 * vendor/hiredis) linked in as the built-in module `hiredis.hiredis`. mayhem/test.sh runs upstream's
 * pytest suite with it (`hiredis-python -m pytest tests`): `import hiredis` loads the package from the
 * source tree and its `from hiredis.hiredis import ...` resolves to this built-in, so the suite tests
 * the extension code that build.sh just compiled, with the project's normal flags.
 */
#include <Python.h>

PyMODINIT_FUNC PyInit_hiredis(void);

int main(int argc, char **argv) {
    if (PyImport_AppendInittab("hiredis.hiredis", PyInit_hiredis) < 0) return 1;
    return Py_BytesMain(argc, argv);
}
