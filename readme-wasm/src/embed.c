// SPDX-License-Identifier: Apache-2.0
#include <Python.h>

// Embed only trusted scripts. README bytes arrive on stdin at render time.
static const char setup[] = {
#embed "initialize.py" suffix(,)
    0
};
static const char entry[] = {
#embed "entry.py" suffix(,)
    0
};

// Wizer snapshots the live interpreter when this function returns.
__attribute__((export_name("wizer-initialize")))
void initialize(void) {
    Py_InitializeEx(0);
    if (PyRun_SimpleString(setup) != 0) {
        __builtin_trap();
    }
}

// Warehouse instantiates a fresh copy of the snapshot for each render.
__attribute__((export_name("_start")))
void render(void) {
    if (PyRun_SimpleString(entry) != 0) {
        __builtin_trap();
    }
}
